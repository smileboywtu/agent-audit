package metrics

import (
	"context"
	"log"
	"sort"
	"time"
)

const (
	defaultInterval  = time.Minute
	defaultRetention = 14 * 24 * time.Hour
	catchUpLimit     = 120
	cleanupEvery     = time.Hour
	queryTimeout     = 30 * time.Second
)

// Sampler 周期采样：把模型计数增量按 1 分钟桶累计并 replace 落库，对刚关闭的
// 整分钟桶用 SQL 精确统计引擎吞吐，并按保留期删除过期桶。单写者假设：同一
// 时刻只有一个引擎进程运行采样器，replace 覆盖因此幂等，重启/追补不会翻倍。
type Sampler struct {
	Store     Store
	Sources   map[string]CounterSource
	Interval  time.Duration
	Retention time.Duration
	Now       func() time.Time
	Logf      func(format string, args ...any)
}

// Run 阻塞运行直到 ctx 取消；取消时尽力补刷一次内存累计再退出。
func (s *Sampler) Run(ctx context.Context) {
	interval, retention := s.interval(), s.retention()
	now := func() time.Time {
		if s.Now != nil {
			return s.Now().UTC()
		}
		return time.Now().UTC()
	}

	start := now()
	snapshots := make(map[string]Snapshot, len(s.Sources))
	for name, source := range s.Sources {
		snapshots[name] = source.Snapshot()
	}
	acc := map[string]map[time.Time]BucketRow{}
	s.seed(ctx, acc, start)
	lastEngine := bucketStart(start)
	var lastCleanup time.Time
	prev := start

	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			flushCtx, cancel := context.WithTimeout(context.Background(), queryTimeout)
			s.flush(flushCtx, acc, now())
			s.flushEngine(flushCtx, &lastEngine, now())
			cancel()
			return
		case <-timer.C:
		}
		tick := now()
		s.drainModels(snapshots, acc, tick, prev)
		s.flush(ctx, acc, tick)
		s.flushEngine(ctx, &lastEngine, tick)
		if tick.Sub(lastCleanup) >= cleanupEvery && s.cleanup(ctx, tick, retention) {
			lastCleanup = tick
		}
		prev = tick
		timer.Reset(interval)
	}
}

// drainModels 把自上次 tick 以来的计数增量计入上个 tick 所属的分钟桶；
// 跨桶的增量整体归属旧桶，偏差不超过一个采样间隔。
func (s *Sampler) drainModels(snapshots map[string]Snapshot, acc map[string]map[time.Time]BucketRow, tick, prev time.Time) {
	for name, source := range s.Sources {
		current := source.Snapshot()
		delta := current.Sub(snapshots[name])
		snapshots[name] = current
		if delta == (Snapshot{}) {
			continue
		}
		bucket := bucketStart(prev)
		row := acc[name][bucket]
		row.Metric = name
		row.BucketStart = bucket
		row.Calls += delta.Calls
		row.Failures += delta.Failures
		row.LatencyMS += delta.LatencyMS
		if acc[name] == nil {
			acc[name] = map[time.Time]BucketRow{}
		}
		acc[name][bucket] = row
	}
}

// flush 把内存累计桶 replace 落库；已关闭且写成功的桶从内存移除，失败保留
// 全部累计待下个 tick 重试。
func (s *Sampler) flush(ctx context.Context, acc map[string]map[time.Time]BucketRow, now time.Time) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	for name, buckets := range acc {
		keys := make([]time.Time, 0, len(buckets))
		for bucket := range buckets {
			keys = append(keys, bucket)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i].Before(keys[j]) })
		for _, bucket := range keys {
			row := buckets[bucket]
			row.Metric = name
			if err := s.Store.UpsertMetricBucket(ctx, row); err != nil {
				s.logf("metrics: upsert %s@%s: %v", name, bucket.Format(time.RFC3339), err)
				return
			}
			if !bucket.Add(time.Minute).After(now) {
				delete(buckets, bucket)
			}
		}
	}
}

// flushEngine 对每个刚关闭的整分钟桶统计引擎三项吞吐；自 lastEngine 追补，
// 上限 catchUpLimit 个桶，失败时游标停在当前桶待重试。
func (s *Sampler) flushEngine(ctx context.Context, lastEngine *time.Time, now time.Time) {
	target := bucketStart(now)
	for processed := 0; lastEngine.Before(target); processed++ {
		bucket := *lastEngine
		if processed >= catchUpLimit {
			s.logf("metrics: engine catch-up capped, %d buckets behind", target.Sub(bucket)/time.Minute)
			return
		}
		ctx, cancel := context.WithTimeout(ctx, queryTimeout)
		counts, err := s.Store.EngineWindowCounts(ctx, bucket, bucket.Add(time.Minute))
		if err == nil {
			for _, row := range []BucketRow{
				{Metric: MetricEngineIngest, BucketStart: bucket, Calls: counts.Ingest},
				{Metric: MetricEngineDecision, BucketStart: bucket, Calls: counts.Decisions},
				{Metric: MetricEngineEvaluation, BucketStart: bucket, Calls: counts.Evaluations},
			} {
				if err = s.Store.UpsertMetricBucket(ctx, row); err != nil {
					break
				}
			}
		}
		cancel()
		if err != nil {
			s.logf("metrics: engine %s: %v", bucket.Format(time.RFC3339), err)
			return
		}
		*lastEngine = bucket.Add(time.Minute)
	}
}

// seed 读取当前分钟已有的模型桶作为内存累计初值，保证重启不重置当前桶。
func (s *Sampler) seed(ctx context.Context, acc map[string]map[time.Time]BucketRow, now time.Time) {
	names := make([]string, 0, len(s.Sources))
	for name := range s.Sources {
		names = append(names, name)
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rows, err := s.Store.LoadMetricBuckets(ctx, names, bucketStart(now), bucketStart(now).Add(time.Minute))
	if err != nil {
		s.logf("metrics: seed: %v", err)
		return
	}
	for _, row := range rows {
		if acc[row.Metric] == nil {
			acc[row.Metric] = map[time.Time]BucketRow{}
		}
		acc[row.Metric][bucketStart(row.BucketStart)] = row
	}
}

// cleanup 删除超出保留期的桶并修剪内存累计，成功返回 true。
func (s *Sampler) cleanup(ctx context.Context, now time.Time, retention time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	removed, err := s.Store.DeleteMetricsBefore(ctx, now.Add(-retention))
	if err != nil {
		s.logf("metrics: cleanup: %v", err)
		return false
	}
	if removed > 0 {
		s.logf("metrics: removed %d expired buckets", removed)
	}
	return true
}

func (s *Sampler) interval() time.Duration {
	if s.Interval > 0 {
		return s.Interval
	}
	return defaultInterval
}

func (s *Sampler) retention() time.Duration {
	if s.Retention > 0 {
		return s.Retention
	}
	return defaultRetention
}

func (s *Sampler) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

// bucketStart 按 UTC 整分钟对齐。
func bucketStart(t time.Time) time.Time {
	return t.UTC().Truncate(time.Minute)
}

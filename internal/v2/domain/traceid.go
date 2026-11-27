package domain

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"
)

const TraceIDLength = 32

// TraceIDGenerator 用客户端 IP 的数值形式、粗粒度 UTC 时间槽、密码学随机数
// 和四位序号生成不透明的 W3C 兼容 trace ID。
type TraceIDGenerator struct {
	random   io.Reader
	now      func() time.Time
	sequence atomic.Uint32
}

func NewTraceIDGenerator() *TraceIDGenerator {
	return newTraceIDGenerator(rand.Reader, time.Now)
}

func newTraceIDGenerator(random io.Reader, now func() time.Time) *TraceIDGenerator {
	return &TraceIDGenerator{random: random, now: now}
}

// NewTraceID 用 clientIP、10 分钟 UTC 时间槽、随机数和四位原子序号拼出 36 字节
// 后再 SHA-256，输出 32 位 hex。时间槽只到粗粒度，避免通过 trace_id 推断精确时间。
func (g *TraceIDGenerator) NewTraceID(clientIP net.IP) (string, error) {
	ip16 := clientIP.To16()
	if ip16 == nil {
		return "", fmt.Errorf("invalid client ip")
	}
	var material [36]byte
	copy(material[:16], ip16)
	binary.BigEndian.PutUint16(material[16:18], utcTenMinuteSlot(g.now()))
	if _, err := io.ReadFull(g.random, material[18:34]); err != nil {
		return "", fmt.Errorf("trace id random: %w", err)
	}
	binary.BigEndian.PutUint16(material[34:36], uint16(g.sequence.Add(1)%10000))
	sum := sha256.Sum256(material[:])
	return hex.EncodeToString(sum[:16]), nil
}

func utcTenMinuteSlot(at time.Time) uint16 {
	utc := at.UTC()
	return uint16((utc.Hour()*60 + utc.Minute()) / 10)
}

// ValidTraceID 校验格式（32 hex、非全零）。
func ValidTraceID(traceID string) bool {
	if len(traceID) != TraceIDLength || traceID == "00000000000000000000000000000000" {
		return false
	}
	decoded, err := hex.DecodeString(traceID)
	return err == nil && len(decoded) == 16
}

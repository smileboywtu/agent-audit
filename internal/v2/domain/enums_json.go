package domain

// 本文件为 enums.go 中每个枚举提供 JSON 编解码：序列化输出原始字符串，
// 反序列化经校验后拒绝未知取值。

import "encoding/json"

func (k PolicyKind) MarshalJSON() ([]byte, error) { return json.Marshal(string(k)) }
func (k *PolicyKind) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, PolicyKind.Valid)
	if err != nil {
		return err
	}
	*k = v
	return nil
}

func (f PolicyFamily) MarshalJSON() ([]byte, error) { return json.Marshal(string(f)) }
func (f *PolicyFamily) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, PolicyFamily.Valid)
	if err != nil {
		return err
	}
	*f = v
	return nil
}

func (t ExecutorType) MarshalJSON() ([]byte, error) { return json.Marshal(string(t)) }
func (t *ExecutorType) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, ExecutorType.Valid)
	if err != nil {
		return err
	}
	*t = v
	return nil
}

func (s InputScope) MarshalJSON() ([]byte, error) { return json.Marshal(string(s)) }
func (s *InputScope) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, InputScope.Valid)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

func (c PrecedenceClass) MarshalJSON() ([]byte, error) { return json.Marshal(string(c)) }
func (c *PrecedenceClass) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, PrecedenceClass.Valid)
	if err != nil {
		return err
	}
	*c = v
	return nil
}

func (m PolicyMode) MarshalJSON() ([]byte, error) { return json.Marshal(string(m)) }
func (m *PolicyMode) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, PolicyMode.Valid)
	if err != nil {
		return err
	}
	*m = v
	return nil
}

func (p PostDecision) MarshalJSON() ([]byte, error) { return json.Marshal(string(p)) }
func (p *PostDecision) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, PostDecision.Valid)
	if err != nil {
		return err
	}
	*p = v
	return nil
}

func (s ResultStatus) MarshalJSON() ([]byte, error) { return json.Marshal(string(s)) }
func (s *ResultStatus) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, ResultStatus.Valid)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

func (s StageStatus) MarshalJSON() ([]byte, error) { return json.Marshal(string(s)) }
func (s *StageStatus) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, StageStatus.Valid)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

func (c Coverage) MarshalJSON() ([]byte, error) { return json.Marshal(string(c)) }
func (c *Coverage) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, Coverage.Valid)
	if err != nil {
		return err
	}
	*c = v
	return nil
}

func (t FindingType) MarshalJSON() ([]byte, error) { return json.Marshal(string(t)) }
func (t *FindingType) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, FindingType.Valid)
	if err != nil {
		return err
	}
	*t = v
	return nil
}

func (t CategoryType) MarshalJSON() ([]byte, error) { return json.Marshal(string(t)) }
func (t *CategoryType) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, CategoryType.Valid)
	if err != nil {
		return err
	}
	*t = v
	return nil
}

func (e Effect) MarshalJSON() ([]byte, error) { return json.Marshal(string(e)) }
func (e *Effect) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, Effect.Valid)
	if err != nil {
		return err
	}
	*e = v
	return nil
}

func (r Resolution) MarshalJSON() ([]byte, error) { return json.Marshal(string(r)) }
func (r *Resolution) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, Resolution.Valid)
	if err != nil {
		return err
	}
	*r = v
	return nil
}

func (d Decision) MarshalJSON() ([]byte, error) { return json.Marshal(string(d)) }
func (d *Decision) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, Decision.Valid)
	if err != nil {
		return err
	}
	*d = v
	return nil
}

func (s DecisionSource) MarshalJSON() ([]byte, error) { return json.Marshal(string(s)) }
func (s *DecisionSource) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, DecisionSource.Valid)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

func (s AuditStatus) MarshalJSON() ([]byte, error) { return json.Marshal(string(s)) }
func (s *AuditStatus) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, AuditStatus.Valid)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

func (m ExecutionMode) MarshalJSON() ([]byte, error) { return json.Marshal(string(m)) }
func (m *ExecutionMode) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, ExecutionMode.Valid)
	if err != nil {
		return err
	}
	*m = v
	return nil
}

func (s IngressStatus) MarshalJSON() ([]byte, error) { return json.Marshal(string(s)) }
func (s *IngressStatus) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, IngressStatus.Valid)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

func (a ReportedAction) MarshalJSON() ([]byte, error) { return json.Marshal(string(a)) }
func (a *ReportedAction) UnmarshalJSON(b []byte) error {
	v, err := unmarshalEnum(b, ReportedAction.Valid)
	if err != nil {
		return err
	}
	*a = v
	return nil
}

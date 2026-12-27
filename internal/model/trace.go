package model

// TraceMode identifies which execution mode produced a QueryTrace.
type TraceMode string

const (
	TraceModeVuln    TraceMode = "vuln"
	TraceModeSecure  TraceMode = "secure"
	TraceModeConsole TraceMode = "sql"
)

// RedactedValue is displayed in Query Inspector traces for sensitive parameters
// such as passwords in Secure Mode.
const RedactedValue = "[REDACTED]"

// QueryParam records a single bound query parameter for Secure Mode inspection.
type QueryParam struct {
	Name     string
	Value    string
	Redacted bool
}

// QueryTrace captures SQL execution details for the live Query Inspector.
// All fields are rendered through html/template auto-escaping.
type QueryTrace struct {
	Mode               TraceMode
	Label              string
	IntendedSQL        string
	ExecutedSQL        string
	CompatibilityNotes []string
	Params             []QueryParam
	RowCount           int
	RowsAffected       int64
	Error              string
	Blocked            bool
}

// NewQueryTrace initializes a QueryTrace for the given mode, action label, and
// intended SQL template.
func NewQueryTrace(mode TraceMode, label, intendedSQL string) *QueryTrace {
	return &QueryTrace{
		Mode:        mode,
		Label:       label,
		IntendedSQL: intendedSQL,
		ExecutedSQL: intendedSQL,
	}
}

// AddParam appends a bound parameter to the trace, masking its value when
// redact is true so raw secrets never enter HTML responses.
func (t *QueryTrace) AddParam(name, value string, redact bool) {
	v := value
	if redact {
		v = RedactedValue
	}
	t.Params = append(t.Params, QueryParam{
		Name:     name,
		Value:    v,
		Redacted: redact,
	})
}

// AddCompatNote records a MySQL-to-SQLite compatibility rewrite note.
func (t *QueryTrace) AddCompatNote(note string) {
	if note == "" {
		return
	}
	t.CompatibilityNotes = append(t.CompatibilityNotes, note)
}

// HasCompatNote reports whether any compatibility notes were attached.
func (t *QueryTrace) HasCompatNote() bool {
	return len(t.CompatibilityNotes) > 0
}

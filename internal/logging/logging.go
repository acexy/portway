// Package logging provides the project's structured logging entry point.
package logging

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/acexy/golang-toolkit/logger"
	"github.com/acexy/golang-toolkit/util/coll"
	"github.com/acexy/portway/internal/config"
	"github.com/sirupsen/logrus"
)

var consoleFieldPriority = []string{
	"event",
	"proxy_type",
	"proxy_name",
	"forward_name",
	"remote_address",
	"local_address",
	"result",
	"reason",
	"error_code",
	"stage",
	"retryable",
	"status_code",
	"duration_ms",
	"setup_ms",
	"visitor_to_client_bytes",
	"client_to_visitor_bytes",
	"transport_to_local_bytes",
	"local_to_transport_bytes",
	"client_id",
	"session_id",
	"link_id",
	"error",
}

type consoleFormatter struct{}

func (consoleFormatter) Format(entry *logrus.Entry) ([]byte, error) {
	var output bytes.Buffer
	component, _ := entry.Data["component"].(string)
	_, _ = fmt.Fprintf(
		&output,
		"%s %-5s %-15s %s",
		entry.Time.Format("2006-01-02 15:04:05.000"),
		consoleLevel(entry.Level),
		component,
		entry.Message,
	)
	written := map[string]struct{}{"component": {}}
	for _, field := range consoleFieldPriority {
		value, exists := entry.Data[field]
		if !exists {
			continue
		}
		writeConsoleField(&output, field, value)
		written[field] = struct{}{}
	}
	remaining := make([]string, 0, len(entry.Data))
	for field := range entry.Data {
		if _, exists := written[field]; !exists {
			remaining = append(remaining, field)
		}
	}
	sort.Strings(remaining)
	for _, field := range remaining {
		writeConsoleField(&output, field, entry.Data[field])
	}
	output.WriteByte('\n')
	return output.Bytes(), nil
}

func consoleLevel(level logrus.Level) string {
	switch level {
	case logrus.TraceLevel:
		return "TRACE"
	case logrus.DebugLevel:
		return "DEBUG"
	case logrus.InfoLevel:
		return "INFO"
	case logrus.WarnLevel:
		return "WARN"
	case logrus.ErrorLevel, logrus.FatalLevel, logrus.PanicLevel:
		return "ERROR"
	default:
		return strings.ToUpper(level.String())
	}
}

func writeConsoleField(output *bytes.Buffer, field string, value any) {
	text := fmt.Sprint(value)
	if text == "" || strings.ContainsAny(text, " \t\r\n\"=") {
		text = strconv.Quote(text)
	}
	_, _ = fmt.Fprintf(output, " %s=%s", field, text)
}

// Logger adds stable project fields to messages written through golang-toolkit.
type Logger struct {
	component string
	fields    map[string]any
}

// WindowCounter bounds repeated log events while retaining the number suppressed
// since the previous emitted event.
type WindowCounter struct {
	interval time.Duration
	lastLog  atomic.Int64
	count    atomic.Uint64
}

// NewWindowCounter creates a fixed-window event counter.
func NewWindowCounter(interval time.Duration) *WindowCounter {
	return &WindowCounter{interval: interval}
}

// Record reports whether the caller should emit a log and returns the number of
// events observed since the previous emitted log.
func (counter *WindowCounter) Record(now time.Time) (uint64, bool) {
	counter.count.Add(1)
	nowNano := now.UnixNano()
	previous := counter.lastLog.Load()
	if previous != 0 && time.Duration(nowNano-previous) < counter.interval {
		return 0, false
	}
	if !counter.lastLog.CompareAndSwap(previous, nowNano) {
		return 0, false
	}
	return counter.count.Swap(0), true
}

// EnableConsole configures the process-wide console logger from project configuration.
func EnableConsole(level config.LogLevel) error {
	toolkitLevel, err := toolkitLogLevel(level)
	if err != nil {
		return err
	}
	logger.EnableConsole(toolkitLevel)
	logger.Logrus().SetFormatter(consoleFormatter{})
	return nil
}

// SetConsoleLevel updates the initialized process logger without rebuilding its
// output, formatter, or hooks. It is safe to call repeatedly during reloads.
func SetConsoleLevel(level config.LogLevel) error {
	toolkitLevel, err := toolkitLogLevel(level)
	if err != nil {
		return err
	}
	logger.Logrus().SetLevel(logrus.Level(toolkitLevel))
	return nil
}

// New creates a logger associated with one project component.
func New(component string) *Logger {
	return &Logger{component: component}
}

// WithComponent creates a logger for a child responsibility while preserving context fields.
func (l *Logger) WithComponent(component string) *Logger {
	return &Logger{component: component, fields: l.fields}
}

// WithField creates a logger that includes one additional stable field.
func (l *Logger) WithField(field string, value any) *Logger {
	return l.WithFields(map[string]any{field: value})
}

// WithFields creates a logger that includes additional stable fields.
func (l *Logger) WithFields(fields map[string]any) *Logger {
	combinedFields := make(map[string]any, len(l.fields)+len(fields))
	coll.MapMerge(combinedFields, l.fields)
	coll.MapMerge(combinedFields, fields)
	return &Logger{
		component: l.component,
		fields:    combinedFields,
	}
}

func (l *Logger) TraceEnabled() bool { return logger.Logrus().IsLevelEnabled(logrus.TraceLevel) }
func (l *Logger) DebugEnabled() bool { return logger.Logrus().IsLevelEnabled(logrus.DebugLevel) }

// Event fields override stable fields, including the component, as in WithField.
func (l *Logger) eventEntry(fields map[string]any) *logrus.Entry {
	combined := make(logrus.Fields, len(l.fields)+len(fields)+1)
	combined["component"] = l.component
	coll.MapMerge(combined, l.fields)
	coll.MapMerge(combined, fields)
	return logger.Logrus().WithFields(combined)
}

// Trace writes detailed protocol and lifecycle diagnostics.
func (l *Logger) Trace(message string) {
	entry := logger.Logrus().WithField("component", l.component)
	for field, value := range l.fields {
		entry = entry.WithField(field, value)
	}
	entry.Trace(message)
}

// TraceWithField writes a trace message with one event-specific field.
func (l *Logger) TraceWithField(message string, field string, value any) {
	entry := logger.Logrus().WithField("component", l.component)
	for stableField, stableValue := range l.fields {
		entry = entry.WithField(stableField, stableValue)
	}
	entry.WithField(field, value).Trace(message)
}

// TraceWithFields writes a trace message with event-specific fields.
func (l *Logger) TraceWithFields(message string, fields map[string]any) {
	if l.TraceEnabled() {
		l.eventEntry(fields).Trace(message)
	}
}

// Debug writes low-frequency request or connection diagnostics.
func (l *Logger) Debug(message string) {
	entry := logger.Logrus().WithField("component", l.component)
	for field, value := range l.fields {
		entry = entry.WithField(field, value)
	}
	entry.Debug(message)
}

// DebugWithFields writes debug diagnostics with event-specific fields.
func (l *Logger) DebugWithFields(message string, fields map[string]any) {
	if l.DebugEnabled() {
		l.eventEntry(fields).Debug(message)
	}
}

// Info writes an informational message.
func (l *Logger) Info(message string) {
	entry := logger.Logrus().WithField("component", l.component)
	for field, value := range l.fields {
		entry = entry.WithField(field, value)
	}
	entry.Info(message)
}

// InfoWithField writes an informational message with one structured field.
func (l *Logger) InfoWithField(message string, field string, value any) {
	entry := logger.Logrus().WithField("component", l.component)
	for stableField, stableValue := range l.fields {
		entry = entry.WithField(stableField, stableValue)
	}
	entry.WithField(field, value).Info(message)
}

// InfoWithFields writes an informational event with structured fields.
func (l *Logger) InfoWithFields(message string, fields map[string]any) {
	entry := logger.Logrus().WithField("component", l.component)
	for stableField, stableValue := range l.fields {
		entry = entry.WithField(stableField, stableValue)
	}
	for field, value := range fields {
		entry = entry.WithField(field, value)
	}
	entry.Info(message)
}

// Warn writes a recoverable failure or rejection with its cause.
func (l *Logger) Warn(message string, cause error) {
	entry := logger.Logrus().WithField("component", l.component)
	for field, value := range l.fields {
		entry = entry.WithField(field, value)
	}
	if cause != nil {
		entry = entry.WithError(cause)
	}
	entry.Warn(message)
}

// WarnWithFields writes a recoverable failure with structured fields.
func (l *Logger) WarnWithFields(message string, cause error, fields map[string]any) {
	entry := logger.Logrus().WithField("component", l.component)
	for stableField, stableValue := range l.fields {
		entry = entry.WithField(stableField, stableValue)
	}
	for field, value := range fields {
		entry = entry.WithField(field, value)
	}
	if cause != nil {
		entry = entry.WithError(cause)
	}
	entry.Warn(message)
}

// Error writes an error message with its cause.
func (l *Logger) Error(message string, cause error) {
	entry := logger.Logrus().WithField("component", l.component)
	for field, value := range l.fields {
		entry = entry.WithField(field, value)
	}
	entry.WithError(cause).Error(message)
}

func toolkitLogLevel(level config.LogLevel) (logger.Level, error) {
	switch level {
	case config.LogLevelTrace:
		return logger.TraceLevel, nil
	case config.LogLevelDebug:
		return logger.DebugLevel, nil
	case config.LogLevelInfo:
		return logger.InfoLevel, nil
	case config.LogLevelWarn:
		return logger.WarnLevel, nil
	case config.LogLevelError:
		return logger.ErrorLevel, nil
	default:
		return logger.InfoLevel, fmt.Errorf("unsupported log level %q", level)
	}
}

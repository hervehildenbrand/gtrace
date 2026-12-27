package export

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/hervehildenbrand/gtrace/pkg/hop"
)

// Exporter is the interface for trace result exporters.
type Exporter interface {
	Export(w io.Writer, tr *hop.TraceResult) error
}

// multiExporter is implemented by built-in exporters to write one or more traces.
type multiExporter interface {
	exportAll(w io.Writer, traces []*hop.TraceResult) error
}

// Format represents an export format.
type Format string

const (
	FormatJSON Format = "json"
	FormatCSV  Format = "csv"
	FormatText Format = "text"
)

// DetectFormat determines the export format from a filename.
func DetectFormat(filename string) Format {
	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".json":
		return FormatJSON
	case ".csv":
		return FormatCSV
	case ".txt", ".text":
		return FormatText
	default:
		return FormatJSON // Default to JSON
	}
}

// ValidateFormat checks whether format is a supported export format.
func ValidateFormat(format Format) error {
	switch format {
	case FormatJSON, FormatCSV, FormatText, "txt":
		return nil
	default:
		return fmt.Errorf("unsupported format: %s", format)
	}
}

// NewExporter creates an exporter for the given format.
func NewExporter(format Format) (Exporter, error) {
	if err := ValidateFormat(format); err != nil {
		return nil, err
	}
	switch format {
	case FormatJSON:
		return NewJSONExporter(), nil
	case FormatCSV:
		return NewCSVExporter(), nil
	case FormatText, "txt":
		return NewTextExporter(), nil
	default:
		return nil, fmt.Errorf("unsupported format: %s", format)
	}
}

// ExportToFile exports one or more trace results to a file.
// Format and trace arguments are validated before creating or truncating filename.
func ExportToFile(filename string, format Format, traces ...*hop.TraceResult) error {
	if len(traces) == 0 {
		return fmt.Errorf("no trace results to export")
	}
	for i, tr := range traces {
		if tr == nil {
			return fmt.Errorf("trace result %d is nil", i)
		}
	}

	if format == "" {
		format = DetectFormat(filename)
	}

	exporter, err := NewExporter(format)
	if err != nil {
		return err
	}

	f, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("failed to create file: %w", err)
	}

	if err := exportTraces(exporter, f, traces); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to export: %w", err)
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("failed to close file: %w", err)
	}

	return nil
}

func exportTraces(exporter Exporter, w io.Writer, traces []*hop.TraceResult) error {
	if me, ok := exporter.(multiExporter); ok {
		return me.exportAll(w, traces)
	}
	return exporter.Export(w, traces[0])
}

package display

import "github.com/charmbracelet/lipgloss"

// Shared styles for terminal displays.
var (
	titleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("205"))

	headerStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("240"))

	hopStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("252"))

	ipStyle = lipgloss.NewStyle().
		Foreground(lipgloss.Color("39"))

	hostnameStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("243"))

	rttStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("82"))

	timeoutStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("196"))

	asnStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("208"))

	mplsStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("141"))

	mtuStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("214"))

	statusStyle = lipgloss.NewStyle().
			Background(lipgloss.Color("235")).
			Padding(0, 1)
)

// Sparkline characters (from low to high).
var sparkChars = []rune{'▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'}

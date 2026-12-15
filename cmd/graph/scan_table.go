package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"unicode/utf8"

	"golang.org/x/term"
)

const (
	tableGap       = 2
	tableMinColumn = 12
)

// terminalWidth is the width of out when it is a terminal, else 0 (no limit).
// COLUMNS is the fallback when the size cannot be read.
func terminalWidth(out io.Writer, getenv func(string) string) int {
	f, ok := out.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return 0
	}
	if w, _, err := term.GetSize(int(f.Fd())); err == nil && w > 0 {
		return w
	}
	if w, err := strconv.Atoi(getenv("COLUMNS")); err == nil && w > 0 {
		return w
	}
	return 0
}

// writeTable prints the findings table. With width > 0 no line is longer than
// width where that is possible: REGION is dropped first, then RESOURCE and
// TITLE are truncated with an ellipsis. SEVERITY and CHECK are never cut, so
// a very narrow terminal can still overflow.
func writeTable(w io.Writer, fs []scanFinding, width int) error {
	rows := [][]string{{"SEVERITY", "CHECK", "RESOURCE", "REGION", "TITLE"}}
	for _, f := range fs {
		rows = append(rows, []string{string(f.Severity), f.CheckID, f.ResourceID, f.Region, f.Title})
	}
	if width > 0 {
		rows = fitRows(rows, width)
	}
	var b strings.Builder
	for _, r := range rows {
		b.WriteString(strings.Join(r, "\t") + "\n")
	}
	tw := tabwriter.NewWriter(w, 0, 4, tableGap, ' ', 0)
	if _, err := tw.Write([]byte(b.String())); err != nil {
		return fmt.Errorf("scan: write: %w", err)
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("scan: write: %w", err)
	}
	return nil
}

const (
	colSeverity = 0
	colCheck    = 1
	colResource = 2
	colRegion   = 3
	colTitle    = 4
)

func columnWidths(rows [][]string) []int {
	widths := make([]int, len(rows[0]))
	for _, r := range rows {
		for i, c := range r {
			widths[i] = max(widths[i], utf8.RuneCountInString(c))
		}
	}
	return widths
}

func rowWidth(widths []int) int {
	total := tableGap * (len(widths) - 1)
	for _, w := range widths {
		total += w
	}
	return total
}

func fitRows(rows [][]string, width int) [][]string {
	widths := columnWidths(rows)
	if rowWidth(widths) <= width {
		return rows
	}
	rows = dropColumn(rows, colRegion)
	widths = columnWidths(rows)
	if rowWidth(widths) <= width {
		return rows
	}
	// After the drop the columns are SEVERITY, CHECK, RESOURCE, TITLE.
	resource, title := 2, 3
	fixed := tableGap*(len(widths)-1) + widths[colSeverity] + widths[colCheck]
	resW, titleW := splitBudget(width-fixed, widths[resource], widths[title])
	for i := 1; i < len(rows); i++ {
		rows[i][resource] = truncate(rows[i][resource], resW)
		rows[i][title] = truncate(rows[i][title], titleW)
	}
	return rows
}

func dropColumn(rows [][]string, col int) [][]string {
	out := make([][]string, len(rows))
	for i, r := range rows {
		out[i] = append(append([]string{}, r[:col]...), r[col+1:]...)
	}
	return out
}

// splitBudget shares budget between two columns with natural widths a and b:
// the shorter keeps what it needs and the longer gets the rest, but neither
// goes below tableMinColumn.
func splitBudget(budget, a, b int) (int, int) {
	if a+b <= budget {
		return a, b
	}
	half := budget / 2
	switch {
	case a <= half:
		return a, max(budget-a, tableMinColumn)
	case b <= half:
		return max(budget-b, tableMinColumn), b
	}
	return max(half, tableMinColumn), max(budget-half, tableMinColumn)
}

func truncate(s string, width int) string {
	if utf8.RuneCountInString(s) <= width {
		return s
	}
	r := []rune(s)
	return string(r[:width-1]) + "…"
}

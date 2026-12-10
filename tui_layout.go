package main

import (
	"fmt"
	"os"
	"strings"
	"unicode"

	"github.com/rivo/uniseg"
	"golang.org/x/sys/unix"
)

type tuiHit struct {
	row, left, right int
	key              string
}

type tuiCell struct {
	label, key, tone string
	focused          bool
}

func (s *tuiState) draw() {
	width, height := 80, 24
	if size, err := unix.IoctlGetWinsize(int(os.Stdout.Fd()), unix.TIOCGWINSZ); err == nil && size.Col > 1 && size.Row > 1 {
		width, height = int(size.Col)-1, int(size.Row)
	}
	fmt.Print(s.frame(width, height))
}

func (s *tuiState) frame(width, height int) string {
	s.targets = nil
	var frame strings.Builder
	frame.WriteString("\x1b[H\x1b[2J")
	if width < 26 || height < 12 {
		frame.WriteString(clipLine("放大终端 · q 退出", width))
		return frame.String()
	}
	content := min(width, 78)
	left := (width-content)/2 + 1
	inner := content - 4
	accent, positive, danger := "\x1b[94m", "\x1b[92m", "\x1b[91m"
	muted, strong, focus, reset := "\x1b[2m", "\x1b[1m", "\x1b[1;4m", "\x1b[0m"
	colorterm := strings.ToLower(os.Getenv("COLORTERM"))
	if colorterm == "truecolor" || colorterm == "24bit" {
		// sing-man's default blue, positive and danger colors.
		accent, positive, danger = "\x1b[38;2;137;180;250m", "\x1b[38;2;166;227;161m", "\x1b[38;2;243;139;168m"
	}
	if os.Getenv("NO_COLOR") != "" {
		accent, positive, danger = "", "", ""
	}
	write := func(row, col int, line, tone string) {
		fmt.Fprintf(&frame, "\x1b[%d;%dH%s%s%s", row, col, tone, clipLine(line, width-col+1), reset)
	}
	hit := func(row, col, size int, key string) {
		if key != "" {
			s.targets = append(s.targets, tuiHit{row, col, col + size - 1, key})
		}
	}
	write(1, left, "TCP Boost "+version, strong)
	if s.tab != statusStep {
		x := left
		for i, label := range []string{"1 准备", "2 测试"} {
			tone := muted
			size := uniseg.StringWidth(label)
			if i == s.tab || i == testStep && s.tab == reportStep {
				tone = accent + strong
				write(3, x, strings.Repeat("━", size), accent)
			}
			write(2, x, label, tone)
			x += size + 3
		}
	}
	var rows [][]tuiCell
	var actions []tuiCell
	add := func(cells ...tuiCell) { rows = append(rows, cells) }
	line := func(label, tone string) { add(tuiCell{label: label, tone: tone}) }
	section := func(label string) {
		if len(rows) != 0 && height >= 16 {
			line("", "")
		}
		line(label, strong)
	}
	detail := func(value string) {
		for _, part := range tuiWrap(value, inner) {
			line(part, "")
		}
	}
	choices := func(values, labels []string, current, key string, focused bool) {
		cells := make([]tuiCell, 0, len(values))
		for i, value := range values {
			marker, tone := "○", ""
			if value == current {
				marker, tone = "●", accent
			}
			cells = append(cells, tuiCell{marker + " " + labels[i], key + value, tone, focused && value == current})
		}
		cellWidth := tuiCellWidth(cells, inner)
		perLine := (inner + 1) / (cellWidth + 1)
		for len(cells) > 0 {
			n := min(perLine, len(cells))
			add(cells[:n]...)
			cells = cells[n:]
		}
	}
	title, hint := "", "↑↓ 移动 · Enter 选择 · q 退出"
	scrollStart := -1
	switch {
	case s.confirm:
		title, hint = "应用设置", "←→ 选择 · Enter 执行 · Esc 取消"
		if content < 40 {
			hint = "Enter 执行 · Esc 取消"
		}
		action := "应用"
		if s.tab == setupStep && s.result.Conclusion == "Preparation required" {
			title, action = "准备测速环境", "准备并测速"
		}
		if s.restoring {
			title, action = "还原上次设置", "还原"
			if s.restoreEnvironment {
				title = "还原测速环境"
			}
		}
		actions = []tuiCell{{"取消", "confirm:cancel", "", !s.confirmAction}, {action, "confirm:apply", danger, s.confirmAction}}
		scrollStart = len(rows)
		if !s.restoring {
			if content >= 58 {
				hint = "←→ 选择 · ↑↓ 滚动 · Enter 执行 · Esc 取消"
			}
			scrollStart = len(rows)
			for _, plan := range s.result.Changes {
				detail(plan.Device + " · " + plan.Path)
				detail(plan.Before + " → " + plan.After)
				if plan.Preparation == bbrPackage {
					detail("安装 " + bbrPackage)
					detail(packagedBBRDefault)
				} else if plan.Preparation == sqmPackage {
					detail("安装 " + sqmPackage)
				} else if plan.Preparation != "" {
					detail("加载 " + plan.Preparation)
				}
			}
		}
	case s.tab == setupStep:
		title = "测试准备"
		if height >= 16 {
			section("运行模式")
		}
		choices(tuiModes, []string{tuiModeLabels["local"], tuiModeLabels["dual"], tuiModeLabels["wait"]}, s.config.mode, "mode:", s.focus == 0)
		if height >= 16 && s.config.mode != "local" {
			section("测试参数")
		}
		if s.config.mode == "wait" {
			line("监听  "+s.listen, muted)
		}
		for i, field := range s.activeFields() {
			focused := s.focus == i+1
			if field.value == &s.config.direction {
				section(field.name)
				choices(tuiDirections, []string{"上下行", "下载", "上传"}, *field.value, "direction:", focused)
				continue
			}
			value := *field.value
			label := field.name + strings.Repeat(" ", max(2, 11-uniseg.StringWidth(field.name)))
			tone := ""
			if focused && s.edit {
				value = tuiTail(value, inner-uniseg.StringWidth(label)-3) + "▏"
				hint = "Enter 保存 · Esc 取消"
			} else if value == "" {
				value, tone = "未设置", muted
			}
			key := fmt.Sprintf("field:%d", i+1)
			if s.connecting {
				key, focused, tone = "", false, muted
			}
			add(tuiCell{label + value, key, tone, focused})
		}
		if s.connecting {
			actions = []tuiCell{{"取消连接", "interrupt", danger, true}}
			hint = "Enter 或 Esc 取消连接"
		} else if label, action := s.setupAction(); !s.edit && action != "" {
			actions = []tuiCell{{label, action, accent, s.focus == len(s.activeFields())+1}}
		}
		if s.canEditSQM() && !s.showSQM && !s.edit && !s.connecting {
			actions = append(actions, tuiCell{"SQM", "setup:sqm", "", false})
			hint += " · S SQM"
		}
	case s.tab == testStep:
		title, hint = "测试进度", "Enter 或 Esc 取消"
		if s.waiting {
			title = "等待联调"
		}
		actions = []tuiCell{{"取消", "interrupt", danger, true}}
		if s.waiting {
			line(s.listen, muted)
		} else {
			line(s.config.target, muted)
		}
		detail(tuiProgress(s.status))
	case s.tab == reportStep || s.tab == statusStep:
		title, hint = "测试结果", "Tab 选择 · Enter 执行 · ↑↓ 滚动 · Esc 返回"
		if content < 40 {
			hint = "Enter 执行 · Esc 返回"
		}
		out := s.result
		if s.tab == statusStep {
			title = "检测状态"
			hint = "Tab 选择 · Enter 执行 · q 退出"
			if content < 40 {
				hint = "Enter 执行 · q 退出"
			}
		}
		for i, action := range s.resultActions() {
			action.focused, action.tone = i == s.resultAction, accent
			if action.key == "result:again" && s.failed {
				action.label = "返回准备"
			}
			actions = append(actions, action)
		}
		scrollStart = len(rows)
		if s.tab == statusStep {
			if hasTestData(out) {
				section("上次测试")
				detail(out.Target)
				detail(tuiProgress(out.Conclusion))
			}
			if s.applied.RestorePoint != "" {
				section("上次应用")
				detail("还原点 " + s.applied.RestorePoint)
				for _, plan := range s.applied.Changes {
					detail(plan.Device + " · " + plan.Path)
					detail(plan.After)
				}
				for _, result := range s.applied.Environment {
					detail(result)
				}
			}
		} else {
			for _, value := range strings.Split(strings.TrimSpace(summary(out)), "\n") {
				detail(value)
			}
			if s.config.output != "" {
				detail("报告  " + s.config.output)
			}
		}
	}
	if s.pair.code != "" {
		section("首次配对")
		detail(s.pair.code)
		actions = []tuiCell{{"两端一致", "pair:approve", accent, false}, {"取消", "interrupt", danger, true}}
		hint = "Y 两端一致 · Esc 取消"
	}
	buttonWidth := 1
	for _, button := range actions {
		buttonWidth = max(buttonWidth, uniseg.StringWidth(button.label)+6)
	}
	buttonWidth = min(inner, buttonWidth)
	buttonsPerRow := max(1, (inner+2)/(buttonWidth+2))
	buttonRows := (len(actions) + buttonsPerRow - 1) / buttonsPerRow
	statusTone := accent
	if s.failed {
		statusTone = danger
	} else if s.tab == statusStep && s.applied.RestorePoint != "" {
		statusTone = positive
	}
	status := tuiProgress(s.status)
	if (status == "" || status == "就绪") && s.tab == setupStep && !s.edit && !s.connecting {
		if err := s.setupError(); err != nil {
			status = err.Error()
		}
	}
	var statusLines []string
	if s.tab != testStep && !s.confirm && status != "" && status != "就绪" {
		statusLines = tuiWrap(status, inner)
		statusLines = statusLines[:min(len(statusLines), 1+(height-12)/8)]
	}
	gap := 0
	if height >= 16 && buttonRows > 0 {
		gap = 1
	}
	space := max(1, height-7-buttonRows-len(statusLines)-gap)
	offset := 0
	if scrollStart >= 0 {
		s.scroll = min(s.scroll, max(0, len(rows)-space))
		rows = append(rows[:scrollStart:scrollStart], rows[scrollStart+s.scroll:]...)
	} else {
		for i, row := range rows {
			for _, cell := range row {
				if cell.focused {
					offset = max(0, i-space+1)
				}
			}
		}
	}
	rows = rows[offset:min(len(rows), offset+space)]
	write(4, left, strings.Repeat("─", content), muted)
	write(5, left, title, strong)
	for i, row := range rows {
		y, x := 6+i, left+2
		cellWidth := tuiCellWidth(row, inner)
		if len(row) == 1 {
			cellWidth = inner
		}
		for _, cell := range row {
			tone, label := cell.tone, cell.label
			if cell.key != "" {
				marker := " "
				if cell.focused {
					marker, tone = "┃", tone+focus
				}
				label = marker + " " + label
			}
			write(y, x, clipLine(label, cellWidth), tone)
			hit(y, x, cellWidth, cell.key)
			x += cellWidth + 1
		}
	}
	y := 6 + len(rows)
	for _, value := range statusLines {
		write(y, left+2, value, statusTone)
		y++
	}
	if buttonRows > 0 && gap != 0 {
		write(y, left, strings.Repeat("─", content), muted)
		y++
	}
	for i, button := range actions {
		x := left + 2 + i%buttonsPerRow*(buttonWidth+2)
		row := y + i/buttonsPerRow
		label := clipLine(button.label, buttonWidth-4)
		padding := buttonWidth - 4 - uniseg.StringWidth(label)
		tone := button.tone
		if button.focused {
			tone += "\x1b[1;7m"
		}
		write(row, x, "[ "+label+strings.Repeat(" ", padding)+" ]", tone)
		hit(row, x, buttonWidth, button.key)
	}
	write(height, left, clipLine(hint, content), muted)
	return frame.String()
}

func tuiProgress(value string) string {
	switch value {
	case "Checking endpoint":
		return "检查测速服务"
	case "Connecting":
		return "核对联调链路"
	case "Test complete":
		return "测试完成"
	case "No changes suggested":
		return "测试完成，无需修改"
	}
	value = strings.Replace(value, "A download ", "下载 ", 1)
	return strings.Replace(value, "A upload ", "上传 ", 1)
}

func tuiCellWidth(cells []tuiCell, available int) int {
	width := 1
	for _, cell := range cells {
		width = max(width, uniseg.StringWidth(cell.label)+2)
	}
	return min(available, width)
}

func tuiWrap(value string, width int) []string {
	var lines []string
	var line strings.Builder
	used := 0
	g := uniseg.NewGraphemes(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, value))
	for g.Next() {
		if used+g.Width() > width {
			lines = append(lines, line.String())
			line.Reset()
			used = 0
		}
		line.WriteString(g.Str())
		used += g.Width()
	}
	if line.Len() > 0 {
		lines = append(lines, line.String())
	}
	return lines
}

func tuiTail(value string, width int) string {
	g := uniseg.NewGraphemes(value)
	total := uniseg.StringWidth(value)
	for total > width && g.Next() {
		total -= g.Width()
		_, end := g.Positions()
		if total <= width {
			return value[end:]
		}
	}
	return value
}

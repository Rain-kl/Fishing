package sshpot

import (
	"fmt"
	"strconv"
	"strings"
)

type chainSep int

const (
	sepSeq chainSep = iota // ; or newline or start
	sepAnd                 // &&
	sepOr                  // ||
)

type chainItem struct {
	cmd string
	sep chainSep
}

// splitCommandList splits a POSIX shell script into sequential/conditional items,
// preserving quotes, escapes, command substitutions, and `{ ... }` / `( ... )` blocks.
func splitCommandList(input string) []chainItem {
	var items []chainItem
	var cur strings.Builder

	nextSep := sepSeq
	inSingle := false
	inDouble := false
	braceDepth := 0
	parenDepth := 0
	inComment := false
	atWordStart := true

	flush := func(sep chainSep) {
		if cmd := strings.TrimSpace(cur.String()); cmd != "" {
			items = append(items, chainItem{cmd: cmd, sep: nextSep})
		}
		cur.Reset()
		nextSep = sep
		atWordStart = true
	}

	for i := 0; i < len(input); i++ {
		ch := input[i]

		if inComment {
			if ch == '\n' {
				inComment = false
				if braceDepth == 0 && parenDepth == 0 {
					flush(sepSeq)
				} else {
					cur.WriteByte(ch)
				}
			}
			continue
		}

		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			cur.WriteByte(ch)
			atWordStart = false
			continue
		}

		if inDouble {
			if ch == '\\' && i+1 < len(input) {
				cur.WriteByte(ch)
				cur.WriteByte(input[i+1])
				i++
				atWordStart = false
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			cur.WriteByte(ch)
			atWordStart = false
			continue
		}

		if ch == '\\' && i+1 < len(input) {
			if input[i+1] == '\n' {
				i++
				continue
			}
			cur.WriteByte(ch)
			cur.WriteByte(input[i+1])
			i++
			atWordStart = false
			continue
		}

		if ch == '\'' {
			inSingle = true
			cur.WriteByte(ch)
			atWordStart = false
			continue
		}

		if ch == '"' {
			inDouble = true
			cur.WriteByte(ch)
			atWordStart = false
			continue
		}

		if atWordStart && ch == '#' {
			inComment = true
			continue
		}

		switch ch {
		case '{':
			braceDepth++
			cur.WriteByte(ch)
			atWordStart = false
		case '}':
			if braceDepth > 0 {
				braceDepth--
			}
			cur.WriteByte(ch)
			atWordStart = false
		case '(':
			parenDepth++
			cur.WriteByte(ch)
			atWordStart = false
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
			cur.WriteByte(ch)
			atWordStart = false
		case ';':
			if braceDepth == 0 && parenDepth == 0 {
				flush(sepSeq)
			} else {
				cur.WriteByte(ch)
				atWordStart = true
			}
		case '\n':
			if braceDepth == 0 && parenDepth == 0 {
				flush(sepSeq)
			} else {
				cur.WriteByte(ch)
				atWordStart = true
			}
		case '&':
			if braceDepth == 0 && parenDepth == 0 && i+1 < len(input) && input[i+1] == '&' {
				flush(sepAnd)
				i++
			} else {
				cur.WriteByte(ch)
				atWordStart = false
			}
		case '|':
			if braceDepth == 0 && parenDepth == 0 && i+1 < len(input) && input[i+1] == '|' {
				flush(sepOr)
				i++
			} else {
				cur.WriteByte(ch)
				atWordStart = false
			}
		case ' ', '\t', '\r':
			cur.WriteByte(ch)
			atWordStart = true
		default:
			cur.WriteByte(ch)
			atWordStart = false
		}
	}

	if cmd := strings.TrimSpace(cur.String()); cmd != "" {
		items = append(items, chainItem{cmd: cmd, sep: nextSep})
	}
	return items
}

func isValidIdent(s string) bool {
	if len(s) == 0 || !isIdentStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isIdentPart(s[i]) {
			return false
		}
	}
	return true
}

// parseFuncDef parses POSIX/Bash function definitions:
// `name() { body; }`, `function name() { body; }`, or `function name { body; }`.
func parseFuncDef(segment string) (name, body string, ok bool) {
	trimmed := strings.TrimSpace(segment)
	if trimmed == "" {
		return "", "", false
	}

	rest := trimmed
	hasKeyword := false
	if strings.HasPrefix(rest, "function") && len(rest) > len("function") && (rest[len("function")] == ' ' || rest[len("function")] == '\t') {
		hasKeyword = true
		rest = strings.TrimSpace(rest[len("function"):])
	}

	i := 0
	for i < len(rest) && isIdentPart(rest[i]) {
		i++
	}
	if i == 0 {
		return "", "", false
	}
	candName := rest[:i]
	if !isValidIdent(candName) {
		return "", "", false
	}
	rest = strings.TrimSpace(rest[i:])

	hasParens := false
	if strings.HasPrefix(rest, "(") {
		afterOpen := strings.TrimSpace(rest[1:])
		if !strings.HasPrefix(afterOpen, ")") {
			return "", "", false
		}
		hasParens = true
		rest = strings.TrimSpace(afterOpen[1:])
	}

	if !hasParens && !hasKeyword {
		return "", "", false
	}
	if !strings.HasPrefix(rest, "{") {
		return "", "", false
	}

	endIdx := findMatchingBrace(rest, 0)
	if endIdx < 0 {
		return "", "", false
	}
	trailing := strings.TrimSpace(rest[endIdx+1:])
	if trailing != "" {
		return "", "", false
	}
	return candName, rest[1:endIdx], true
}

func findMatchingBrace(src string, openIdx int) int {
	depth := 0
	inSingle := false
	inDouble := false
	for i := openIdx; i < len(src); i++ {
		ch := src[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(src) {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if ch == '\\' && i+1 < len(src) {
			i++
			continue
		}
		if ch == '\'' {
			inSingle = true
			continue
		}
		if ch == '"' {
			inDouble = true
			continue
		}
		if ch == '{' {
			depth++
		} else if ch == '}' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

type wordPart struct {
	text         string
	splitOnSpace bool
}

// expandCommandWords splits a single simple command into leading variable assignments,
// expanded arguments (supporting mixed adjacent quotes, $(), $(()), $VAR, $@, $$, etc.),
// and strips benign fd redirections.
func expandCommandWords(cmdLine string, s *FakeShell) (map[string]string, []string, bool) {
	rawTokens := splitRawTokens(cmdLine)
	if len(rawTokens) == 0 {
		return nil, nil, false
	}

	discardStdout := false
	filtered := make([]string, 0, len(rawTokens))
	for i := 0; i < len(rawTokens); i++ {
		tok := rawTokens[i]
		if tok == "2>&1" || tok == ">&2" || tok == "&>/dev/null" {
			if tok == "&>/dev/null" {
				discardStdout = true
			}
			continue
		}
		if tok == "2>/dev/null" {
			continue
		}
		if tok == ">/dev/null" || tok == "1>/dev/null" {
			discardStdout = true
			continue
		}
		if (tok == ">" || tok == "1>" || tok == "2>" || tok == "&>") && i+1 < len(rawTokens) {
			if tok == ">" || tok == "1>" || tok == "&>" {
				if rawTokens[i+1] == "/dev/null" {
					discardStdout = true
				}
			}
			i++
			continue
		}
		if strings.HasPrefix(tok, ">") || strings.HasPrefix(tok, "1>") || strings.HasPrefix(tok, "2>") {
			if strings.HasPrefix(tok, ">/dev/null") || strings.HasPrefix(tok, "1>/dev/null") {
				discardStdout = true
			}
			continue
		}
		filtered = append(filtered, tok)
	}

	assigns := make(map[string]string)
	args := make([]string, 0, len(filtered))
	parsingAssigns := true

	for _, tok := range filtered {
		if parsingAssigns {
			if eq := strings.IndexByte(tok, '='); eq > 0 && isValidIdent(tok[:eq]) {
				name := tok[:eq]
				valTok := tok[eq+1:]
				valWords := expandSingleToken(valTok, s)
				assigns[name] = strings.Join(valWords, " ")
				continue
			}
			parsingAssigns = false
		}
		expanded := expandSingleToken(tok, s)
		args = append(args, expanded...)
	}

	return assigns, args, discardStdout
}

func splitRawTokens(cmd string) []string {
	var tokens []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	parenDepth := 0
	inToken := false

	flush := func() {
		if inToken {
			tokens = append(tokens, cur.String())
			cur.Reset()
			inToken = false
		}
	}

	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			cur.WriteByte(ch)
			inToken = true
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(cmd) {
				cur.WriteByte(ch)
				cur.WriteByte(cmd[i+1])
				i++
				inToken = true
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			cur.WriteByte(ch)
			inToken = true
			continue
		}
		if ch == '\\' && i+1 < len(cmd) {
			cur.WriteByte(ch)
			cur.WriteByte(cmd[i+1])
			i++
			inToken = true
			continue
		}
		if ch == '\'' {
			inSingle = true
			cur.WriteByte(ch)
			inToken = true
			continue
		}
		if ch == '"' {
			inDouble = true
			cur.WriteByte(ch)
			inToken = true
			continue
		}
		if ch == '$' && i+1 < len(cmd) && cmd[i+1] == '(' {
			parenDepth++
			cur.WriteByte(ch)
			cur.WriteByte(cmd[i+1])
			i++
			inToken = true
			continue
		}
		if parenDepth > 0 {
			if ch == '(' {
				parenDepth++
			} else if ch == ')' {
				parenDepth--
			}
			cur.WriteByte(ch)
			inToken = true
			continue
		}
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			flush()
			continue
		}
		cur.WriteByte(ch)
		inToken = true
	}
	flush()
	return tokens
}

func expandSingleToken(tok string, s *FakeShell) []string {
	// Special case: exact `"$@"` yields 0 words when posArgs is empty, or one word per positional arg.
	if tok == `"$@"` {
		out := make([]string, len(s.posArgs))
		copy(out, s.posArgs)
		return out
	}

	var cur strings.Builder
	var results []string
	hasQuoted := false
	inSingle := false
	inDouble := false

	appendText := func(txt string, splitFields bool) {
		if !splitFields {
			cur.WriteString(txt)
			return
		}
		fields := strings.Fields(txt)
		if len(fields) == 0 {
			return
		}
		if cur.Len() > 0 {
			cur.WriteString(fields[0])
			if len(fields) > 1 {
				results = append(results, cur.String())
				cur.Reset()
				for _, f := range fields[1 : len(fields)-1] {
					results = append(results, f)
				}
				cur.WriteString(fields[len(fields)-1])
			}
			return
		}
		for _, f := range fields[:len(fields)-1] {
			results = append(results, f)
		}
		cur.WriteString(fields[len(fields)-1])
	}

	for i := 0; i < len(tok); i++ {
		ch := tok[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
				continue
			}
			cur.WriteByte(ch)
			continue
		}
		if inDouble {
			if ch == '"' {
				inDouble = false
				continue
			}
			if ch == '\\' && i+1 < len(tok) {
				next := tok[i+1]
				if next == '"' || next == '\\' || next == '$' || next == '`' {
					cur.WriteByte(next)
					i++
					continue
				}
				cur.WriteByte(ch)
				continue
			}
			if ch == '$' {
				val, nextIdx := expandDollar(tok, i, s)
				cur.WriteString(val)
				i = nextIdx
				continue
			}
			cur.WriteByte(ch)
			continue
		}

		switch ch {
		case '\'':
			inSingle = true
			hasQuoted = true
		case '"':
			inDouble = true
			hasQuoted = true
		case '\\':
			if i+1 < len(tok) {
				cur.WriteByte(tok[i+1])
				i++
			}
		case '$':
			val, nextIdx := expandDollar(tok, i, s)
			appendText(val, true)
			i = nextIdx
		default:
			cur.WriteByte(ch)
		}
	}

	if cur.Len() > 0 || hasQuoted || len(results) > 0 {
		results = append(results, cur.String())
	}
	return results
}

func expandDollar(src string, dollarIdx int, s *FakeShell) (string, int) {
	if dollarIdx+1 >= len(src) {
		return "$", dollarIdx
	}
	next := src[dollarIdx+1]

	// $(( ... )) arithmetic expansion
	if next == '(' && dollarIdx+2 < len(src) && src[dollarIdx+2] == '(' {
		endIdx := findDoubleParenEnd(src, dollarIdx+3)
		if endIdx >= 0 {
			inner := src[dollarIdx+3 : endIdx]
			expandedInner := expandDoubleQuotedString(inner, s)
			val, err := evalArithmetic(expandedInner, s.lookupVar)
			if err != nil {
				return "0", endIdx + 1
			}
			return strconv.FormatInt(val, 10), endIdx + 1
		}
	}

	// $( ... ) command substitution
	if next == '(' {
		endIdx := findMatchingParen(src, dollarIdx+1)
		if endIdx >= 0 {
			cmdScript := src[dollarIdx+2 : endIdx]
			sub := s.cloneSubshell(s.shellName, s.posArgs)
			out, _, _ := sub.executeScript(cmdScript)
			return strings.TrimRight(out, "\n"), endIdx
		}
	}

	// ${ ... } parameter expansion
	if next == '{' {
		endIdx := findMatchingBrace(src, dollarIdx+1)
		if endIdx >= 0 {
			expr := src[dollarIdx+2 : endIdx]
			return evalBraceParam(expr, s), endIdx
		}
	}

	switch next {
	case '$':
		return strconv.Itoa(s.pid), dollarIdx + 1
	case '?':
		return strconv.Itoa(s.lastExit), dollarIdx + 1
	case '#':
		return strconv.Itoa(len(s.posArgs)), dollarIdx + 1
	case '0':
		return s.shellName, dollarIdx + 1
	case '*', '@':
		return strings.Join(s.posArgs, " "), dollarIdx + 1
	}

	if next >= '1' && next <= '9' {
		idx := int(next - '1')
		if idx < len(s.posArgs) {
			return s.posArgs[idx], dollarIdx + 1
		}
		return "", dollarIdx + 1
	}

	if isIdentStart(next) {
		end := dollarIdx + 2
		for end < len(src) && isIdentPart(src[end]) {
			end++
		}
		name := src[dollarIdx+1 : end]
		return s.lookupVar(name), end - 1
	}

	return "$", dollarIdx
}

func expandDoubleQuotedString(inner string, s *FakeShell) string {
	var sb strings.Builder
	for i := 0; i < len(inner); i++ {
		if inner[i] == '$' {
			val, nextIdx := expandDollar(inner, i, s)
			sb.WriteString(val)
			i = nextIdx
			continue
		}
		sb.WriteByte(inner[i])
	}
	return sb.String()
}

func evalBraceParam(expr string, s *FakeShell) string {
	if strings.HasPrefix(expr, "#") && len(expr) > 1 {
		name := expr[1:]
		if name == "*" || name == "@" {
			return strconv.Itoa(len(s.posArgs))
		}
		return strconv.Itoa(len(s.lookupParam(name)))
	}

	for _, op := range []string{":-", "-", ":=", "="} {
		if idx := strings.Index(expr, op); idx > 0 {
			name := expr[:idx]
			fallback := expandDoubleQuotedString(expr[idx+len(op):], s)
			val, isSet := s.lookupParamWithPresence(name)
			useFallback := !isSet || (strings.HasPrefix(op, ":") && val == "")
			if useFallback {
				if strings.HasSuffix(op, "=") && isValidIdent(name) {
					s.vars[name] = fallback
				}
				return fallback
			}
			return val
		}
	}

	return s.lookupParam(expr)
}

func findDoubleParenEnd(src string, start int) int {
	depth := 0
	for i := start; i < len(src); i++ {
		if src[i] == '(' {
			depth++
			continue
		}
		if src[i] == ')' {
			if depth == 0 && i+1 < len(src) && src[i+1] == ')' {
				return i
			}
			if depth > 0 {
				depth--
			}
		}
	}
	return -1
}

func findMatchingParen(src string, openIdx int) int {
	depth := 0
	inSingle := false
	inDouble := false
	for i := openIdx; i < len(src); i++ {
		ch := src[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(src) {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if ch == '\\' && i+1 < len(src) {
			i++
			continue
		}
		if ch == '\'' {
			inSingle = true
			continue
		}
		if ch == '"' {
			inDouble = true
			continue
		}
		if ch == '(' {
			depth++
		} else if ch == ')' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// formatPrintf emulates POSIX printf, including escape sequences, format specifiers,
// `-v varname`, and argument reuse across multiple passes of the format string.
func formatPrintf(args []string, setVar func(name, val string)) (string, int) {
	idx := 0
	var targetVar string
	for idx < len(args) {
		if args[idx] == "--" {
			idx++
			break
		}
		if args[idx] == "-v" && idx+1 < len(args) {
			targetVar = args[idx+1]
			idx += 2
			continue
		}
		break
	}
	if idx >= len(args) {
		return "bash: printf: usage: printf [-v var] format [arguments]\n", 2
	}

	format := args[idx]
	values := args[idx+1:]
	valIdx := 0
	exitCode := 0

	var out strings.Builder
	const maxPrintfPasses = 64
	for pass := 0; pass < maxPrintfPasses; pass++ {
		usedSpec := false
		for i := 0; i < len(format); i++ {
			ch := format[i]
			if ch == '\\' {
				decoded, consumed := decodePrintfEscape(format[i:], false)
				out.WriteString(decoded)
				i += consumed - 1
				continue
			}
			if ch != '%' {
				out.WriteByte(ch)
				continue
			}
			if i+1 < len(format) && format[i+1] == '%' {
				out.WriteByte('%')
				i++
				continue
			}

			usedSpec = true
			specStart := i
			i++
			for i < len(format) && strings.ContainsRune("-+ #0", rune(format[i])) {
				i++
			}
			for i < len(format) && format[i] >= '0' && format[i] <= '9' {
				i++
			}
			if i < len(format) && format[i] == '.' {
				i++
				for i < len(format) && format[i] >= '0' && format[i] <= '9' {
					i++
				}
			}
			if i >= len(format) {
				out.WriteString(format[specStart:])
				break
			}

			verb := format[i]
			prefix := format[specStart:i]
			arg := ""
			if valIdx < len(values) {
				arg = values[valIdx]
				valIdx++
			}

			switch verb {
			case 's':
				out.WriteString(fmt.Sprintf(prefix+"s", arg))
			case 'b':
				out.WriteString(unescapePrintfB(arg))
			case 'c':
				if len(arg) > 0 {
					out.WriteByte(arg[0])
				} else {
					out.WriteByte(0)
				}
			case 'd', 'i':
				n, ok := parsePrintfInt(arg)
				if !ok {
					exitCode = 1
				}
				out.WriteString(fmt.Sprintf(prefix+"d", n))
			case 'u':
				n, ok := parsePrintfUint(arg)
				if !ok {
					exitCode = 1
				}
				out.WriteString(fmt.Sprintf(prefix+"d", n))
			case 'x', 'X', 'o':
				n, ok := parsePrintfUint(arg)
				if !ok {
					exitCode = 1
				}
				out.WriteString(fmt.Sprintf(prefix+string(verb), n))
			default:
				out.WriteString(format[specStart : i+1])
			}
		}

		if !usedSpec || valIdx >= len(values) {
			break
		}
	}

	rendered := out.String()
	if targetVar != "" && setVar != nil {
		setVar(targetVar, rendered)
		return "", exitCode
	}
	return rendered, exitCode
}

func decodePrintfEscape(s string, stopOnC bool) (string, int) {
	if len(s) < 2 {
		return s, len(s)
	}
	switch s[1] {
	case 'n':
		return "\n", 2
	case 'r':
		return "\r", 2
	case 't':
		return "\t", 2
	case 'a':
		return "\a", 2
	case 'b':
		return "\b", 2
	case 'f':
		return "\f", 2
	case 'v':
		return "\v", 2
	case '\\':
		return "\\", 2
	case '"':
		return "\"", 2
	case '\'':
		return "'", 2
	case 'x':
		end := 2
		for end < len(s) && end < 4 && isHexDigit(s[end]) {
			end++
		}
		if end > 2 {
			v, _ := strconv.ParseUint(s[2:end], 16, 8)
			return string([]byte{byte(v)}), end
		}
		return "\\x", 2
	case '0', '1', '2', '3', '4', '5', '6', '7':
		start := 1
		if s[1] == '0' && len(s) > 2 && s[2] >= '0' && s[2] <= '7' {
			start = 2
		}
		end := start
		for end < len(s) && end-start < 3 && s[end] >= '0' && s[end] <= '7' {
			end++
		}
		v, _ := strconv.ParseUint(s[start:end], 8, 8)
		return string([]byte{byte(v)}), end
	case 'c':
		if stopOnC {
			return "", len(s)
		}
		return "\\c", 2
	default:
		return string([]byte{'\\', s[1]}), 2
	}
}

func unescapePrintfB(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			if i+1 < len(s) && s[i+1] == 'c' {
				break
			}
			dec, consumed := decodePrintfEscape(s[i:], true)
			sb.WriteString(dec)
			i += consumed - 1
			continue
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

func unescapeEchoE(s string) (string, bool) {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			if s[i+1] == 'c' {
				return sb.String(), true
			}
			dec, consumed := decodePrintfEscape(s[i:], true)
			sb.WriteString(dec)
			i += consumed - 1
			continue
		}
		sb.WriteByte(s[i])
	}
	return sb.String(), false
}

func parsePrintfInt(s string) (int64, bool) {
	if s == "" {
		return 0, true
	}
	v, err := strconv.ParseInt(strings.TrimSpace(s), 0, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parsePrintfUint(s string) (uint64, bool) {
	if s == "" {
		return 0, true
	}
	v, err := strconv.ParseUint(strings.TrimSpace(s), 0, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

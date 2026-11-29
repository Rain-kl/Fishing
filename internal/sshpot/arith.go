package sshpot

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

const maxArithDepth = 64

type arithParser struct {
	src       string
	pos       int
	depth     int
	lookupVar func(string) string
}

// evalArithmetic evaluates a POSIX shell $(( ... )) integer arithmetic expression.
func evalArithmetic(expr string, lookupVar func(string) string) (int64, error) {
	p := &arithParser{
		src:       expr,
		lookupVar: lookupVar,
	}
	p.skipSpace()
	if p.pos >= len(p.src) {
		return 0, nil
	}
	val, err := p.parseTernary()
	if err != nil {
		return 0, err
	}
	p.skipSpace()
	if p.pos < len(p.src) {
		return 0, fmt.Errorf("unexpected token %q in arithmetic expression", p.src[p.pos:])
	}
	return val, nil
}

func (p *arithParser) skipSpace() {
	for p.pos < len(p.src) && unicode.IsSpace(rune(p.src[p.pos])) {
		p.pos++
	}
}

func (p *arithParser) match(tok string) bool {
	p.skipSpace()
	if strings.HasPrefix(p.src[p.pos:], tok) {
		p.pos += len(tok)
		return true
	}
	return false
}

func (p *arithParser) enter() error {
	p.depth++
	if p.depth > maxArithDepth {
		return errors.New("arithmetic recursion depth exceeded")
	}
	return nil
}

func (p *arithParser) leave() {
	p.depth--
}

func (p *arithParser) parseTernary() (int64, error) {
	if err := p.enter(); err != nil {
		return 0, err
	}
	defer p.leave()

	cond, err := p.parseLogOr()
	if err != nil {
		return 0, err
	}
	if !p.match("?") {
		return cond, nil
	}
	tVal, err := p.parseTernary()
	if err != nil {
		return 0, err
	}
	if !p.match(":") {
		return 0, errors.New("expected ':' in ternary expression")
	}
	fVal, err := p.parseTernary()
	if err != nil {
		return 0, err
	}
	if cond != 0 {
		return tVal, nil
	}
	return fVal, nil
}

func (p *arithParser) parseLogOr() (int64, error) {
	lhs, err := p.parseLogAnd()
	if err != nil {
		return 0, err
	}
	for p.match("||") {
		rhs, err := p.parseLogAnd()
		if err != nil {
			return 0, err
		}
		if lhs != 0 || rhs != 0 {
			lhs = 1
		} else {
			lhs = 0
		}
	}
	return lhs, nil
}

func (p *arithParser) parseLogAnd() (int64, error) {
	lhs, err := p.parseBitOr()
	if err != nil {
		return 0, err
	}
	for p.match("&&") {
		rhs, err := p.parseBitOr()
		if err != nil {
			return 0, err
		}
		if lhs != 0 && rhs != 0 {
			lhs = 1
		} else {
			lhs = 0
		}
	}
	return lhs, nil
}

func (p *arithParser) parseBitOr() (int64, error) {
	lhs, err := p.parseBitXor()
	if err != nil {
		return 0, err
	}
	for {
		p.skipSpace()
		if strings.HasPrefix(p.src[p.pos:], "||") || !strings.HasPrefix(p.src[p.pos:], "|") {
			break
		}
		p.pos++
		rhs, err := p.parseBitXor()
		if err != nil {
			return 0, err
		}
		lhs |= rhs
	}
	return lhs, nil
}

func (p *arithParser) parseBitXor() (int64, error) {
	lhs, err := p.parseBitAnd()
	if err != nil {
		return 0, err
	}
	for p.match("^") {
		rhs, err := p.parseBitAnd()
		if err != nil {
			return 0, err
		}
		lhs ^= rhs
	}
	return lhs, nil
}

func (p *arithParser) parseBitAnd() (int64, error) {
	lhs, err := p.parseEq()
	if err != nil {
		return 0, err
	}
	for {
		p.skipSpace()
		if strings.HasPrefix(p.src[p.pos:], "&&") || !strings.HasPrefix(p.src[p.pos:], "&") {
			break
		}
		p.pos++
		rhs, err := p.parseEq()
		if err != nil {
			return 0, err
		}
		lhs &= rhs
	}
	return lhs, nil
}

func (p *arithParser) parseEq() (int64, error) {
	lhs, err := p.parseRel()
	if err != nil {
		return 0, err
	}
	for {
		switch {
		case p.match("=="):
			rhs, err := p.parseRel()
			if err != nil {
				return 0, err
			}
			lhs = boolInt(lhs == rhs)
		case p.match("!="):
			rhs, err := p.parseRel()
			if err != nil {
				return 0, err
			}
			lhs = boolInt(lhs != rhs)
		default:
			return lhs, nil
		}
	}
}

func (p *arithParser) parseRel() (int64, error) {
	lhs, err := p.parseShift()
	if err != nil {
		return 0, err
	}
	for {
		p.skipSpace()
		switch {
		case strings.HasPrefix(p.src[p.pos:], "<<") || strings.HasPrefix(p.src[p.pos:], ">>"):
			return lhs, nil
		case p.match("<="):
			rhs, err := p.parseShift()
			if err != nil {
				return 0, err
			}
			lhs = boolInt(lhs <= rhs)
		case p.match(">="):
			rhs, err := p.parseShift()
			if err != nil {
				return 0, err
			}
			lhs = boolInt(lhs >= rhs)
		case p.match("<"):
			rhs, err := p.parseShift()
			if err != nil {
				return 0, err
			}
			lhs = boolInt(lhs < rhs)
		case p.match(">"):
			rhs, err := p.parseShift()
			if err != nil {
				return 0, err
			}
			lhs = boolInt(lhs > rhs)
		default:
			return lhs, nil
		}
	}
}

func (p *arithParser) parseShift() (int64, error) {
	lhs, err := p.parseAdd()
	if err != nil {
		return 0, err
	}
	for {
		switch {
		case p.match("<<"):
			rhs, err := p.parseAdd()
			if err != nil {
				return 0, err
			}
			if rhs < 0 {
				rhs = 0
			}
			lhs = lhs << uint(rhs&63)
		case p.match(">>"):
			rhs, err := p.parseAdd()
			if err != nil {
				return 0, err
			}
			if rhs < 0 {
				rhs = 0
			}
			lhs = lhs >> uint(rhs&63)
		default:
			return lhs, nil
		}
	}
}

func (p *arithParser) parseAdd() (int64, error) {
	lhs, err := p.parseMul()
	if err != nil {
		return 0, err
	}
	for {
		switch {
		case p.match("+"):
			rhs, err := p.parseMul()
			if err != nil {
				return 0, err
			}
			lhs += rhs
		case p.match("-"):
			rhs, err := p.parseMul()
			if err != nil {
				return 0, err
			}
			lhs -= rhs
		default:
			return lhs, nil
		}
	}
}

func (p *arithParser) parseMul() (int64, error) {
	lhs, err := p.parseUnary()
	if err != nil {
		return 0, err
	}
	for {
		switch {
		case p.match("*"):
			rhs, err := p.parseUnary()
			if err != nil {
				return 0, err
			}
			lhs *= rhs
		case p.match("/"):
			rhs, err := p.parseUnary()
			if err != nil {
				return 0, err
			}
			if rhs == 0 {
				return 0, errors.New("division by 0")
			}
			lhs /= rhs
		case p.match("%"):
			rhs, err := p.parseUnary()
			if err != nil {
				return 0, err
			}
			if rhs == 0 {
				return 0, errors.New("division by 0")
			}
			lhs %= rhs
		default:
			return lhs, nil
		}
	}
}

func (p *arithParser) parseUnary() (int64, error) {
	if err := p.enter(); err != nil {
		return 0, err
	}
	defer p.leave()

	p.skipSpace()
	switch {
	case p.match("+"):
		return p.parseUnary()
	case p.match("-"):
		v, err := p.parseUnary()
		return -v, err
	case p.match("!"):
		v, err := p.parseUnary()
		return boolInt(v == 0), err
	case p.match("~"):
		v, err := p.parseUnary()
		return ^v, err
	default:
		return p.parsePrimary()
	}
}

func (p *arithParser) parsePrimary() (int64, error) {
	p.skipSpace()
	if p.pos >= len(p.src) {
		return 0, errors.New("unexpected end of arithmetic expression")
	}

	if p.match("(") {
		val, err := p.parseTernary()
		if err != nil {
			return 0, err
		}
		if !p.match(")") {
			return 0, errors.New("missing closing ')'")
		}
		return val, nil
	}

	if p.src[p.pos] == '$' {
		p.pos++
	}

	start := p.pos
	if p.pos < len(p.src) && isDigit(p.src[p.pos]) {
		for p.pos < len(p.src) && (isAlnum(p.src[p.pos]) || p.src[p.pos] == '_') {
			p.pos++
		}
		lit := p.src[start:p.pos]
		val, err := strconv.ParseInt(lit, 0, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid integer literal %q", lit)
		}
		return val, nil
	}

	if p.pos < len(p.src) && (isIdentStart(p.src[p.pos]) || isDigit(p.src[p.pos])) {
		for p.pos < len(p.src) && isIdentPart(p.src[p.pos]) {
			p.pos++
		}
		name := p.src[start:p.pos]
		if p.lookupVar == nil {
			return 0, nil
		}
		raw := strings.TrimSpace(p.lookupVar(name))
		if raw == "" {
			return 0, nil
		}
		val, err := strconv.ParseInt(raw, 0, 64)
		if err != nil {
			return 0, nil
		}
		return val, nil
	}

	return 0, fmt.Errorf("unexpected character %q", p.src[p.pos])
}

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isIdentPart(b byte) bool {
	return isIdentStart(b) || isDigit(b)
}

func isAlnum(b byte) bool {
	return isIdentStart(b) || isDigit(b)
}

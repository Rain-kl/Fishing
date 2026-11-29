package sshpot

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"maps"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxShellDepth = 16
	maxShellSteps = 256
)

var simulatedBinaries = map[string]string{
	"sh":       "/bin/sh",
	"bash":     "/bin/bash",
	"dash":     "/bin/dash",
	"printf":   "/usr/bin/printf",
	"echo":     "/bin/echo",
	"cat":      "/bin/cat",
	"ls":       "/bin/ls",
	"pwd":      "/bin/pwd",
	"uname":    "/bin/uname",
	"id":       "/usr/bin/id",
	"whoami":   "/usr/bin/whoami",
	"hostname": "/bin/hostname",
	"ps":       "/bin/ps",
	"ip":       "/sbin/ip",
	"ifconfig": "/sbin/ifconfig",
	"ss":       "/bin/ss",
	"netstat":  "/bin/netstat",
	"df":       "/bin/df",
	"free":     "/usr/bin/free",
	"uptime":   "/usr/bin/uptime",
	"w":        "/usr/bin/w",
	"who":      "/usr/bin/who",
	"last":     "/usr/bin/last",
	"date":     "/bin/date",
	"env":      "/usr/bin/env",
	"sleep":    "/bin/sleep",
	"true":     "/bin/true",
	"false":    "/bin/false",
	"which":    "/usr/bin/which",
	"wget":     "/usr/bin/wget",
	"curl":     "/usr/bin/curl",
	"base64":   "/usr/bin/base64",
	"tr":       "/usr/bin/tr",
	"awk":      "/usr/bin/awk",
	"sed":      "/bin/sed",
	"grep":     "/bin/grep",
	"python3":  "/usr/bin/python3",
	"scp":      "/usr/bin/scp",
	"tar":      "/bin/tar",
	"gzip":     "/bin/gzip",
	"dd":       "/bin/dd",
	"chmod":    "/bin/chmod",
	"chown":    "/bin/chown",
	"mkdir":    "/bin/mkdir",
	"touch":    "/usr/bin/touch",
	"rm":       "/bin/rm",
	"mv":       "/bin/mv",
	"cp":       "/bin/cp",
	"head":     "/usr/bin/head",
	"tail":     "/usr/bin/tail",
	"wc":       "/usr/bin/wc",
	"cut":      "/usr/bin/cut",
	"sort":     "/usr/bin/sort",
	"uniq":     "/usr/bin/uniq",
	"kill":     "/bin/kill",
	"openssl":  "/usr/bin/openssl",
	"sudo":     "/usr/bin/sudo",
	"su":       "/bin/su",
}

var shellBuiltins = map[string]struct{}{
	"cd": {}, "echo": {}, "printf": {}, "pwd": {}, "exit": {}, "logout": {},
	"return": {}, "set": {}, "shift": {}, "export": {}, "unset": {}, "local": {},
	"command": {}, "type": {}, "true": {}, "false": {}, ":": {}, "history": {},
	"help": {}, "clear": {},
}

// FakeShell emulates an isolated, stateless-to-host Linux shell purely in memory.
// It never runs external processes, reads host files, or makes network requests.
type FakeShell struct {
	username   string
	hostname   string
	homeDir    string
	cwd        string
	startedAt  time.Time
	sourceIP   string
	history    []string
	dirs       map[string][]fakeEntry
	files      map[string]string
	shellName  string
	pid        int
	pidCounter *int
	lastExit   int
	posArgs    []string
	vars       map[string]string
	funcs      map[string]string
	depth      int
	steps      *int
	returned   bool
}

type fakeEntry struct {
	name  string
	isDir bool
	mode  string
	size  int
	owner string
}

// NewFakeShell initializes a simulated Linux environment for the authenticated user.
func NewFakeShell(username, sourceIP string) *FakeShell {
	homeDir := "/home/" + username
	if username == "root" {
		homeDir = "/root"
	}

	basePID := randomStartPID()
	pidCounter := basePID
	steps := 0

	s := &FakeShell{
		username:   username,
		hostname:   "prod-web-01",
		homeDir:    homeDir,
		cwd:        homeDir,
		startedAt:  time.Now().UTC(),
		sourceIP:   sourceIP,
		history:    make([]string, 0, 32),
		dirs:       make(map[string][]fakeEntry),
		files:      make(map[string]string),
		shellName:  "bash",
		pid:        basePID,
		pidCounter: &pidCounter,
		posArgs:    nil,
		vars: map[string]string{
			"USER":     username,
			"LOGNAME":  username,
			"HOME":     homeDir,
			"PWD":      homeDir,
			"SHELL":    "/bin/bash",
			"PATH":     "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"LANG":     "C.UTF-8",
			"HOSTNAME": "prod-web-01",
			"TERM":     "xterm-256color",
		},
		funcs: make(map[string]string),
		steps: &steps,
	}
	s.initFilesystem()
	return s
}

func randomStartPID() int {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 1420
	}
	return 1200 + int(binary.BigEndian.Uint16(b[:]))%25000
}

func (s *FakeShell) nextPID() int {
	if s.pidCounter == nil {
		p := s.pid + 1
		s.pidCounter = &p
		return p
	}
	*s.pidCounter += 2
	return *s.pidCounter
}

func (s *FakeShell) cloneSubshell(shellName string, args []string) *FakeShell {
	if shellName == "" {
		shellName = s.shellName
	}
	posCopy := make([]string, len(args))
	copy(posCopy, args)

	return &FakeShell{
		username:   s.username,
		hostname:   s.hostname,
		homeDir:    s.homeDir,
		cwd:        s.cwd,
		startedAt:  s.startedAt,
		sourceIP:   s.sourceIP,
		dirs:       s.dirs,
		files:      s.files,
		shellName:  shellName,
		pid:        s.nextPID(),
		pidCounter: s.pidCounter,
		lastExit:   s.lastExit,
		posArgs:    posCopy,
		vars:       maps.Clone(s.vars),
		funcs:      maps.Clone(s.funcs),
		depth:      s.depth + 1,
		steps:      s.steps,
	}
}

func (s *FakeShell) initFilesystem() {
	userEntry := fakeEntry{name: s.username, isDir: true, mode: "drwxr-xr-x", size: 4096, owner: s.username}
	s.dirs["/"] = []fakeEntry{
		{name: "bin", isDir: true, mode: "lrwxrwxrwx", size: 7, owner: "root"},
		{name: "etc", isDir: true, mode: "drwxr-xr-x", size: 4096, owner: "root"},
		{name: "home", isDir: true, mode: "drwxr-xr-x", size: 4096, owner: "root"},
		{name: "opt", isDir: true, mode: "drwxr-xr-x", size: 4096, owner: "root"},
		{name: "proc", isDir: true, mode: "dr-xr-xr-x", size: 0, owner: "root"},
		{name: "root", isDir: true, mode: "drwx------", size: 4096, owner: "root"},
		{name: "tmp", isDir: true, mode: "drwxrwxrwt", size: 4096, owner: "root"},
		{name: "usr", isDir: true, mode: "drwxr-xr-x", size: 4096, owner: "root"},
		{name: "var", isDir: true, mode: "drwxr-xr-x", size: 4096, owner: "root"},
	}
	s.dirs["/root"] = []fakeEntry{
		{name: ".bash_history", isDir: false, mode: "-rw-------", size: 214, owner: "root"},
		{name: ".ssh", isDir: true, mode: "drwx------", size: 4096, owner: "root"},
		{name: "deploy.sh", isDir: false, mode: "-rwxr-x---", size: 412, owner: "root"},
	}
	if s.username == "root" {
		s.dirs["/home"] = []fakeEntry{
			{name: "ubuntu", isDir: true, mode: "drwxr-xr-x", size: 4096, owner: "ubuntu"},
		}
	} else {
		s.dirs["/home"] = []fakeEntry{userEntry}
		s.dirs[s.homeDir] = []fakeEntry{
			{name: ".bashrc", isDir: false, mode: "-rw-r--r--", size: 3771, owner: s.username},
			{name: ".ssh", isDir: true, mode: "drwx------", size: 4096, owner: s.username},
			{name: "notes.txt", isDir: false, mode: "-rw-r--r--", size: 128, owner: s.username},
		}
	}
	s.dirs["/etc"] = []fakeEntry{
		{name: "hostname", isDir: false, mode: "-rw-r--r--", size: 12, owner: "root"},
		{name: "hosts", isDir: false, mode: "-rw-r--r--", size: 184, owner: "root"},
		{name: "os-release", isDir: false, mode: "-rw-r--r--", size: 386, owner: "root"},
		{name: "passwd", isDir: false, mode: "-rw-r--r--", size: 1620, owner: "root"},
		{name: "ssh", isDir: true, mode: "drwxr-xr-x", size: 4096, owner: "root"},
	}
	s.dirs["/etc/ssh"] = []fakeEntry{
		{name: "sshd_config", isDir: false, mode: "-rw-r--r--", size: 3250, owner: "root"},
	}
	s.dirs["/var"] = []fakeEntry{
		{name: "log", isDir: true, mode: "drwxr-xr-x", size: 4096, owner: "root"},
		{name: "www", isDir: true, mode: "drwxr-xr-x", size: 4096, owner: "www-data"},
	}
	s.dirs["/var/log"] = []fakeEntry{
		{name: "auth.log", isDir: false, mode: "-rw-r-----", size: 24576, owner: "syslog"},
		{name: "syslog", isDir: false, mode: "-rw-r-----", size: 98304, owner: "syslog"},
	}
	s.dirs["/var/www"] = []fakeEntry{}
	s.dirs["/tmp"] = []fakeEntry{}
	s.dirs["/opt"] = []fakeEntry{
		{name: "app", isDir: true, mode: "drwxr-xr-x", size: 4096, owner: "root"},
	}
	s.dirs["/opt/app"] = []fakeEntry{}
	s.dirs["/usr"] = []fakeEntry{
		{name: "bin", isDir: true, mode: "drwxr-xr-x", size: 28672, owner: "root"},
		{name: "local", isDir: true, mode: "drwxr-xr-x", size: 4096, owner: "root"},
	}
	s.dirs["/usr/bin"] = []fakeEntry{}
	s.dirs["/usr/local"] = []fakeEntry{}
	s.dirs["/proc"] = []fakeEntry{
		{name: "cpuinfo", isDir: false, mode: "-r--r--r--", size: 0, owner: "root"},
		{name: "meminfo", isDir: false, mode: "-r--r--r--", size: 0, owner: "root"},
		{name: "version", isDir: false, mode: "-r--r--r--", size: 0, owner: "root"},
	}
	s.dirs["/bin"] = s.dirs["/usr/bin"]

	s.files["/etc/hostname"] = s.hostname + "\n"
	s.files["/etc/hosts"] = fmt.Sprintf("127.0.0.1 localhost\n127.0.1.1 %s\n", s.hostname)
	s.files["/etc/os-release"] = `PRETTY_NAME="Ubuntu 22.04.5 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
VERSION="22.04.5 LTS (Jammy Jellyfish)"
VERSION_CODENAME=jammy
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
`
	s.files["/etc/passwd"] = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
sshd:x:108:65534::/run/sshd:/usr/sbin/nologin
ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash
`
	if s.username != "root" && s.username != "ubuntu" {
		s.files["/etc/passwd"] += fmt.Sprintf("%s:x:1001:1001::%s:/bin/bash\n", s.username, s.homeDir)
		s.files[s.homeDir+"/notes.txt"] = "Maintenance window: Sunday 02:00 UTC\n"
		s.files[s.homeDir+"/.bashrc"] = "# ~/.bashrc: executed by bash(1) for non-login shells.\nexport PS1='\\u@\\h:\\w\\$ '\n"
	}
	s.files["/proc/version"] = "Linux version 5.15.0-119-generic (buildd@lcy02-amd64-045) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #129-Ubuntu SMP Fri Aug 2 19:25:20 UTC 2024\n"
	s.files["/proc/cpuinfo"] = "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\ncpu MHz\t\t: 2499.998\n"
	s.files["/proc/meminfo"] = "MemTotal:        4023812 kB\nMemFree:         1482920 kB\nMemAvailable:    2891044 kB\n"
	s.files["/root/.bash_history"] = "systemctl status nginx\ndocker ps\nss -tulpn\ntail -n 50 /var/log/auth.log\n"
	s.files["/root/deploy.sh"] = "#!/bin/bash\nset -e\necho \"deploying application bundle...\"\n"
	s.files["/etc/ssh/sshd_config"] = "Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\nSubsystem sftp /usr/lib/openssh/sftp-server\n"
	s.files["/var/log/auth.log"] = "Nov 22 08:11:02 prod-web-01 sshd[1042]: Server listening on 0.0.0.0 port 22.\n"
	s.files["/var/log/syslog"] = "Nov 22 08:11:01 prod-web-01 systemd[1]: Started OpenBSD Secure Shell server.\n"
}

// Prompt formats the simulated shell prompt for the current working directory.
func (s *FakeShell) Prompt() string {
	displayDir := s.cwd
	if s.cwd == s.homeDir {
		displayDir = "~"
	} else if strings.HasPrefix(s.cwd, s.homeDir+"/") {
		displayDir = "~" + strings.TrimPrefix(s.cwd, s.homeDir)
	}
	symbol := "$"
	if s.username == "root" {
		symbol = "#"
	}
	return fmt.Sprintf("%s@%s:%s%s ", s.username, s.hostname, displayDir, symbol)
}

func (s *FakeShell) lookupVar(name string) string {
	val, _ := s.lookupParamWithPresence(name)
	return val
}

func (s *FakeShell) lookupParam(name string) string {
	val, _ := s.lookupParamWithPresence(name)
	return val
}

func (s *FakeShell) lookupParamWithPresence(name string) (string, bool) {
	switch name {
	case "$":
		return strconv.Itoa(s.pid), true
	case "?":
		return strconv.Itoa(s.lastExit), true
	case "#":
		return strconv.Itoa(len(s.posArgs)), true
	case "0":
		return s.shellName, true
	case "*", "@":
		return strings.Join(s.posArgs, " "), true
	case "PWD":
		return s.cwd, true
	}

	if idx, err := strconv.Atoi(name); err == nil && idx >= 1 {
		if idx <= len(s.posArgs) {
			return s.posArgs[idx-1], true
		}
		return "", false
	}

	val, ok := s.vars[name]
	return val, ok
}

// Execute evaluates a shell command line (supporting `;`, `&&`, `||`, functions,
// subshells, arithmetic, printf, and positional parameters) and returns simulated output,
// exit status, and whether the outer SSH session should terminate.
func (s *FakeShell) Execute(rawLine string) (string, int, bool) {
	trimmed := strings.TrimSpace(rawLine)
	if trimmed == "" {
		return "", 0, false
	}

	s.history = append(s.history, trimmed)
	if s.steps != nil {
		*s.steps = 0
	}
	return s.executeScript(trimmed)
}

func (s *FakeShell) executeScript(script string) (string, int, bool) {
	if s.depth > maxShellDepth {
		return fmt.Sprintf("%s: maximum recursion depth exceeded\n", s.shellName), 2, false
	}

	items := splitCommandList(script)
	if len(items) == 0 {
		return "", 0, false
	}

	var out strings.Builder
	for _, item := range items {
		if item.sep == sepAnd && s.lastExit != 0 {
			continue
		}
		if item.sep == sepOr && s.lastExit == 0 {
			continue
		}

		if s.steps != nil {
			*s.steps++
			if *s.steps > maxShellSteps {
				out.WriteString(fmt.Sprintf("%s: execution step limit exceeded\n", s.shellName))
				s.lastExit = 2
				return out.String(), 2, false
			}
		}

		segOut, code, exit := s.executeSegment(item.cmd)
		if segOut != "" {
			out.WriteString(segOut)
		}
		s.lastExit = code
		if exit || s.returned {
			return out.String(), code, exit
		}
	}
	return out.String(), s.lastExit, false
}

func (s *FakeShell) executeSegment(segment string) (string, int, bool) {
	trimmed := strings.TrimSpace(segment)
	if trimmed == "" {
		return "", 0, false
	}

	if name, body, ok := parseFuncDef(trimmed); ok {
		s.funcs[name] = body
		return "", 0, false
	}

	if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
		if endIdx := findMatchingBrace(trimmed, 0); endIdx == len(trimmed)-1 {
			return s.executeScript(trimmed[1:endIdx])
		}
	}

	if strings.HasPrefix(trimmed, "(") && strings.HasSuffix(trimmed, ")") {
		if endIdx := findMatchingParen(trimmed, 0); endIdx == len(trimmed)-1 {
			sub := s.cloneSubshell(s.shellName, s.posArgs)
			out, code, _ := sub.executeScript(trimmed[1:endIdx])
			return out, code, false
		}
	}

	assigns, args, discardStdout := expandCommandWords(trimmed, s)
	if len(args) == 0 {
		for k, v := range assigns {
			s.vars[k] = v
		}
		return "", 0, false
	}

	var savedVars map[string]string
	if len(assigns) > 0 {
		savedVars = make(map[string]string, len(assigns))
		for k, v := range assigns {
			if prev, exists := s.vars[k]; exists {
				savedVars[k] = prev
			} else {
				savedVars[k] = "\x00__UNSET__"
			}
			s.vars[k] = v
		}
		defer func() {
			for k, prev := range savedVars {
				if prev == "\x00__UNSET__" {
					delete(s.vars, k)
				} else {
					s.vars[k] = prev
				}
			}
		}()
	}

	out, code, exit := s.executeCommand(args[0], args[1:])
	if discardStdout {
		out = ""
	}
	return out, code, exit
}

func (s *FakeShell) executeCommand(cmd string, rest []string) (string, int, bool) {
	// Function invocation takes precedence over external binaries when defined.
	if body, ok := s.funcs[cmd]; ok {
		return s.invokeFunction(body, rest)
	}

	switch cmd {
	case "exit", "logout":
		code := s.lastExit
		if len(rest) > 0 {
			if n, err := strconv.Atoi(rest[0]); err == nil {
				code = n & 0xff
			}
		}
		if s.depth == 0 {
			return "logout\n", code, true
		}
		return "", code, true
	case "return":
		code := s.lastExit
		if len(rest) > 0 {
			if n, err := strconv.Atoi(rest[0]); err == nil {
				code = n & 0xff
			}
		}
		s.returned = true
		return "", code, false
	case "true", ":":
		return "", 0, false
	case "false":
		return "", 1, false
	case "sleep":
		return "", 0, false
	case "sh", "/bin/sh", "bash", "/bin/bash", "dash", "/bin/dash":
		return s.handleSubshellExec(cmd, rest)
	case "printf":
		out, code := formatPrintf(rest, func(name, val string) {
			if isValidIdent(name) {
				s.vars[name] = val
			}
		})
		return out, code, false
	case "set":
		return s.handleSet(rest)
	case "shift":
		return s.handleShift(rest)
	case "export", "local":
		return s.handleExport(rest)
	case "unset":
		for _, k := range rest {
			delete(s.vars, k)
		}
		return "", 0, false
	case "command":
		return s.handleCommandBuiltin(rest)
	case "which", "type":
		return s.handleLookupCmd(cmd, rest)
	case "whoami":
		return s.username + "\n", 0, false
	case "id":
		if s.username == "root" {
			return "uid=0(root) gid=0(root) groups=0(root)\n", 0, false
		}
		return fmt.Sprintf("uid=1001(%s) gid=1001(%s) groups=1001(%s)\n", s.username, s.username, s.username), 0, false
	case "hostname":
		if len(rest) > 0 && rest[0] == "-I" {
			return "10.0.2.15 \n", 0, false
		}
		return s.hostname + "\n", 0, false
	case "uname":
		return s.handleUname(rest), 0, false
	case "pwd":
		return s.cwd + "\n", 0, false
	case "cd":
		return s.handleCD(rest)
	case "ls", "ll":
		return s.handleLS(cmd == "ll", rest)
	case "cat":
		return s.handleCat(rest)
	case "echo":
		return handleEcho(rest), 0, false
	case "ps":
		return s.handlePS(), 0, false
	case "ip", "ifconfig":
		return s.handleIP(cmd), 0, false
	case "netstat", "ss":
		return s.handleNetstat(), 0, false
	case "df":
		return "Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        40G  6.8G   31G  19% /\ntmpfs           2.0G     0  2.0G   0% /dev/shm\n", 0, false
	case "free":
		return "               total        used        free      shared  buff/cache   available\nMem:         4023812     1128420     1482920       12400     1412472     2891044\nSwap:              0           0           0\n", 0, false
	case "uptime":
		return fmt.Sprintf(" %s up 42 days,  3:18,  1 user,  load average: 0.08, 0.04, 0.01\n", time.Now().UTC().Format("15:04:05")), 0, false
	case "w", "who":
		ip := s.sourceIP
		if ip == "" {
			ip = "127.0.0.1"
		}
		return fmt.Sprintf("%s     pts/0        %s (%s)\n", s.username, s.startedAt.Format("2006-01-02 15:04"), ip), 0, false
	case "last":
		ip := s.sourceIP
		if ip == "" {
			ip = "127.0.0.1"
		}
		return fmt.Sprintf("%s   pts/0        %s    %s   still logged in\n", s.username, ip, s.startedAt.Format("Mon Jan _2 15:04")), 0, false
	case "date":
		return time.Now().UTC().Format("Mon Jan _2 15:04:05 UTC 2006") + "\n", 0, false
	case "env":
		return s.handleEnv(), 0, false
	case "history":
		var sb strings.Builder
		for idx, h := range s.history {
			sb.WriteString(fmt.Sprintf("%5d  %s\n", idx+1, h))
		}
		return sb.String(), 0, false
	case "wget":
		target := "remote host"
		for _, a := range rest {
			if !strings.HasPrefix(a, "-") {
				target = a
				break
			}
		}
		return fmt.Sprintf("--%s--  %s\nResolving host... failed: Temporary failure in name resolution.\n", time.Now().UTC().Format("2006-01-02 15:04:05"), target), 4, false
	case "curl":
		return "curl: (6) Could not resolve host\n", 6, false
	case "chmod", "chown", "mkdir", "touch", "rm", "mv", "cp":
		return "", 0, false
	case "sudo":
		if len(rest) == 0 {
			return "usage: sudo -h | -K | -k | -V\n", 1, false
		}
		return fmt.Sprintf("%s is not in the sudoers file.  This incident will be reported.\n", s.username), 1, false
	case "su":
		return "su: Authentication failure\n", 1, false
	case "clear":
		return "\x1b[H\x1b[2J", 0, false
	case "help":
		return "GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\nBuilt-in commands: cd, pwd, ls, cat, echo, printf, set, shift, export, command, id, whoami, uname, ps, ip, ss, df, free, uptime, env, history, exit\n", 0, false
	default:
		return fmt.Sprintf("%s: %s: command not found\n", s.shellName, cmd), 127, false
	}
}

func (s *FakeShell) invokeFunction(body string, callArgs []string) (string, int, bool) {
	if s.depth+1 > maxShellDepth {
		return fmt.Sprintf("%s: maximum function nesting level exceeded\n", s.shellName), 2, false
	}

	savedPos := s.posArgs
	savedDepth := s.depth
	savedReturned := s.returned

	argsCopy := make([]string, len(callArgs))
	copy(argsCopy, callArgs)
	s.posArgs = argsCopy
	s.depth = savedDepth + 1
	s.returned = false

	out, code, exit := s.executeScript(body)

	s.posArgs = savedPos
	s.depth = savedDepth
	s.returned = savedReturned
	return out, code, exit
}

func (s *FakeShell) handleSubshellExec(cmd string, args []string) (string, int, bool) {
	hasDashC := false
	idx := 0
	for idx < len(args) {
		a := args[idx]
		if a == "--" {
			idx++
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if strings.Contains(a[1:], "c") {
				hasDashC = true
			}
			idx++
			continue
		}
		if strings.HasPrefix(a, "+") && len(a) > 1 {
			idx++
			continue
		}
		break
	}

	if !hasDashC || idx >= len(args) {
		return "", 0, false
	}

	script := args[idx]
	subName := path.Base(cmd)
	var subPos []string
	if idx+1 < len(args) {
		subName = args[idx+1]
		if idx+2 < len(args) {
			subPos = args[idx+2:]
		}
	}

	sub := s.cloneSubshell(subName, subPos)
	out, code, _ := sub.executeScript(script)
	return out, code, false
}

func (s *FakeShell) handleSet(args []string) (string, int, bool) {
	if len(args) == 0 {
		return s.handleEnv(), 0, false
	}
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			pos := make([]string, len(args[i+1:]))
			copy(pos, args[i+1:])
			s.posArgs = pos
			return "", 0, false
		}
		if args[i] == "-o" || args[i] == "+o" {
			i++
			continue
		}
		if strings.HasPrefix(args[i], "-") || strings.HasPrefix(args[i], "+") {
			continue
		}
		pos := make([]string, len(args[i:]))
		copy(pos, args[i:])
		s.posArgs = pos
		return "", 0, false
	}
	return "", 0, false
}

func (s *FakeShell) handleShift(args []string) (string, int, bool) {
	n := 1
	if len(args) > 0 {
		parsed, err := strconv.Atoi(args[0])
		if err != nil || parsed < 0 {
			return fmt.Sprintf("%s: shift: %s: numeric argument required\n", s.shellName, args[0]), 1, false
		}
		n = parsed
	}
	if n > len(s.posArgs) {
		return "", 1, false
	}
	s.posArgs = s.posArgs[n:]
	return "", 0, false
}

func (s *FakeShell) handleExport(args []string) (string, int, bool) {
	for _, a := range args {
		if a == "-p" {
			continue
		}
		if eq := strings.IndexByte(a, '='); eq > 0 && isValidIdent(a[:eq]) {
			s.vars[a[:eq]] = a[eq+1:]
		} else if isValidIdent(a) {
			if _, ok := s.vars[a]; !ok {
				s.vars[a] = ""
			}
		}
	}
	return "", 0, false
}

func (s *FakeShell) handleCommandBuiltin(args []string) (string, int, bool) {
	modeV := false
	modeVerbose := false
	idx := 0
	for idx < len(args) {
		a := args[idx]
		if a == "--" {
			idx++
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if strings.Contains(a, "v") {
				modeV = true
			}
			if strings.Contains(a, "V") {
				modeVerbose = true
			}
			idx++
			continue
		}
		break
	}
	if idx >= len(args) {
		return "", 0, false
	}
	if modeV || modeVerbose {
		flag := "which"
		if modeVerbose {
			flag = "type"
		}
		return s.handleLookupCmd(flag, args[idx:])
	}
	return s.executeCommand(args[idx], args[idx+1:])
}

func (s *FakeShell) handleLookupCmd(mode string, targets []string) (string, int, bool) {
	if len(targets) == 0 {
		return "", 1, false
	}
	var out strings.Builder
	exitCode := 0
	for _, name := range targets {
		if _, isFunc := s.funcs[name]; isFunc {
			if mode == "type" {
				out.WriteString(fmt.Sprintf("%s is a function\n", name))
			} else {
				out.WriteString(name + "\n")
			}
			continue
		}
		if _, isBuiltin := shellBuiltins[name]; isBuiltin {
			if mode == "type" {
				out.WriteString(fmt.Sprintf("%s is a shell builtin\n", name))
			} else {
				out.WriteString(name + "\n")
			}
			continue
		}
		if p, ok := simulatedBinaries[name]; ok {
			if mode == "type" {
				out.WriteString(fmt.Sprintf("%s is %s\n", name, p))
			} else {
				out.WriteString(p + "\n")
			}
			continue
		}
		exitCode = 1
	}
	return out.String(), exitCode, false
}

func handleEcho(args []string) string {
	noNewline := false
	interpretEscapes := false
	idx := 0
	for idx < len(args) {
		a := args[idx]
		if len(a) < 2 || a[0] != '-' {
			break
		}
		validFlags := true
		for i := 1; i < len(a); i++ {
			if a[i] != 'n' && a[i] != 'e' && a[i] != 'E' {
				validFlags = false
				break
			}
		}
		if !validFlags {
			break
		}
		for i := 1; i < len(a); i++ {
			switch a[i] {
			case 'n':
				noNewline = true
			case 'e':
				interpretEscapes = true
			case 'E':
				interpretEscapes = false
			}
		}
		idx++
	}

	body := strings.Join(args[idx:], " ")
	if interpretEscapes {
		var stop bool
		body, stop = unescapeEchoE(body)
		if stop {
			return body
		}
	}
	if noNewline {
		return body
	}
	return body + "\n"
}

func (s *FakeShell) handleEnv() string {
	keys := make([]string, 0, len(s.vars))
	for k := range s.vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var sb strings.Builder
	for _, k := range keys {
		sb.WriteString(fmt.Sprintf("%s=%s\n", k, s.vars[k]))
	}
	return sb.String()
}

func (s *FakeShell) handleUname(args []string) string {
	for _, a := range args {
		if strings.Contains(a, "a") {
			return fmt.Sprintf("Linux %s 5.15.0-119-generic #129-Ubuntu SMP Fri Aug 2 19:25:20 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux\n", s.hostname)
		}
		if strings.Contains(a, "r") {
			return "5.15.0-119-generic\n"
		}
		if strings.Contains(a, "m") {
			return "x86_64\n"
		}
	}
	return "Linux\n"
}

func (s *FakeShell) handleCD(args []string) (string, int, bool) {
	target := s.homeDir
	if len(args) > 0 {
		target = s.resolvePath(args[0])
	}
	if _, ok := s.dirs[target]; ok {
		s.cwd = target
		s.vars["PWD"] = target
		return "", 0, false
	}
	if _, ok := s.files[target]; ok {
		return fmt.Sprintf("%s: cd: %s: Not a directory\n", s.shellName, args[0]), 1, false
	}
	return fmt.Sprintf("%s: cd: %s: No such file or directory\n", s.shellName, args[0]), 1, false
}

func (s *FakeShell) handleLS(longDefault bool, args []string) (string, int, bool) {
	showLong := longDefault
	showAll := false
	targetArg := ""

	for _, a := range args {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if strings.Contains(a, "l") {
				showLong = true
			}
			if strings.Contains(a, "a") {
				showAll = true
			}
			continue
		}
		targetArg = a
	}

	target := s.cwd
	if targetArg != "" {
		target = s.resolvePath(targetArg)
	}

	entries, isDir := s.dirs[target]
	if !isDir {
		if content, isFile := s.files[target]; isFile {
			if showLong {
				return fmt.Sprintf("-rw-r--r-- 1 root root %5d Nov 22 08:11 %s\n", len(content), path.Base(target)), 0, false
			}
			return path.Base(target) + "\n", 0, false
		}
		return fmt.Sprintf("ls: cannot access '%s': No such file or directory\n", targetArg), 2, false
	}

	visible := make([]fakeEntry, 0, len(entries))
	for _, e := range entries {
		if !showAll && strings.HasPrefix(e.name, ".") {
			continue
		}
		visible = append(visible, e)
	}
	sort.Slice(visible, func(i, j int) bool {
		return visible[i].name < visible[j].name
	})

	if !showLong {
		names := make([]string, 0, len(visible))
		for _, e := range visible {
			names = append(names, e.name)
		}
		if len(names) == 0 {
			return "", 0, false
		}
		return strings.Join(names, "  ") + "\n", 0, false
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("total %d\n", len(visible)*4))
	for _, e := range visible {
		sb.WriteString(fmt.Sprintf("%s 1 %-8s %-8s %6d Nov 22 08:11 %s\n", e.mode, e.owner, e.owner, e.size, e.name))
	}
	return sb.String(), 0, false
}

func (s *FakeShell) handleCat(args []string) (string, int, bool) {
	if len(args) == 0 {
		return "", 0, false
	}
	var out strings.Builder
	exitCode := 0
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		target := s.resolvePath(a)
		if content, ok := s.files[target]; ok {
			out.WriteString(content)
			continue
		}
		if _, isDir := s.dirs[target]; isDir {
			out.WriteString(fmt.Sprintf("cat: %s: Is a directory\n", a))
			exitCode = 1
			continue
		}
		out.WriteString(fmt.Sprintf("cat: %s: No such file or directory\n", a))
		exitCode = 1
	}
	return out.String(), exitCode, false
}

func (s *FakeShell) handlePS() string {
	return fmt.Sprintf(`  PID TTY          TIME CMD
    1 ?        00:00:02 systemd
  412 ?        00:00:00 sshd
  894 ?        00:00:01 nginx
%5d pts/0    00:00:00 bash
%5d pts/0    00:00:00 ps
`, s.pid, s.pid+1)
}

func (s *FakeShell) handleIP(cmd string) string {
	if cmd == "ifconfig" {
		return `eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
        inet 10.0.2.15  netmask 255.255.255.0  broadcast 10.0.2.255
        ether 02:42:ac:11:00:02  txqueuelen 1000  (Ethernet)
lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
`
	}
	return `1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN
    inet 127.0.0.1/8 scope host lo
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP
    inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0
`
}

func (s *FakeShell) handleNetstat() string {
	return `Netid  State   Recv-Q  Send-Q  Local Address:Port   Peer Address:Port
tcp    LISTEN  0       128     0.0.0.0:22           0.0.0.0:*
tcp    LISTEN  0       511     0.0.0.0:80           0.0.0.0:*
`
}

func (s *FakeShell) resolvePath(p string) string {
	if p == "" || p == "~" {
		return s.homeDir
	}
	if strings.HasPrefix(p, "~/") {
		p = path.Join(s.homeDir, strings.TrimPrefix(p, "~/"))
	} else if !strings.HasPrefix(p, "/") {
		p = path.Join(s.cwd, p)
	}
	return path.Clean(p)
}

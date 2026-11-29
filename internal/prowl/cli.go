package prowl

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"
)

// Version is prowl's version.
const Version = "0.2.0"

const cliUsage = `toren-prowl: project search for AI coding tools, with secrets masked

Usage:
  toren-prowl mcp    [--root .]                         Serve search over MCP stdio (started by a coding tool)
  toren-prowl search [--root .] [--regex] [--glob G] [--limit N] <query>
                                                        Search the project, cited as path:line
  toren-prowl read   [--root .] <path> [start [end]]    Print a line range with secrets masked
  toren-prowl files  [--root .] [--glob G]              List the project's files
  toren-prowl wire   [tool | --installed | --all]       Register prowl in coding tools (Claude Code, OpenCode,
                                                        Codex, Gemini CLI, Antigravity, Cursor, Windsurf, Zed)
  toren-prowl unwire [tool]                             Remove prowl from coding tools
  toren-prowl status                                    Show detected coding tools and whether prowl is wired
  toren-prowl version

Nothing runs in the background: a coding tool starts "toren-prowl mcp" when it
needs it and stops it with itself. There is no index, no database, no server.
`

// Run executes the prowl CLI subcommand.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stdout, cliUsage)
		return 2
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "mcp":
		return runMCP(rest, os.Stdin, stdout, stderr)
	case "search":
		return runSearch(rest, stdout, stderr)
	case "read":
		return runRead(rest, stdout, stderr)
	case "files":
		return runFiles(rest, stdout, stderr)
	case "wire":
		return runWire(rest, stdout, stderr)
	case "unwire":
		return runUnwire(rest, stdout, stderr)
	case "status":
		return runStatus(stdout)
	case "version", "--version":
		_, _ = fmt.Fprintln(stdout, "toren-prowl", Version)
		return 0
	case "-h", "--help", "help":
		_, _ = fmt.Fprint(stdout, cliUsage)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "prowl: unknown subcommand %q\n\n%s", sub, cliUsage)
		return 2
	}
}

func openRoot(fs *flag.FlagSet, root string, stderr io.Writer) (*Workspace, bool) {
	ws, err := OpenWorkspace(root)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "prowl %s: %v\n", fs.Name(), err)
		return nil, false
	}
	return ws, true
}

func runMCP(args []string, in io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "project directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ws, ok := openRoot(fs, *root, stderr)
	if !ok {
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := NewMCPServer(ws).Serve(ctx, in, stdout); err != nil && ctx.Err() == nil {
		_, _ = fmt.Fprintf(stderr, "prowl mcp: %v\n", err)
		return 1
	}
	return 0
}

func runSearch(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("search", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "project directory")
	regex := fs.Bool("regex", false, "treat the query as a regular expression")
	glob := fs.String("glob", "", "only files matching this glob")
	limit := fs.Int("limit", 30, "max results")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		_, _ = fmt.Fprintln(stderr, "prowl search: needs a query")
		return 2
	}
	ws, ok := openRoot(fs, *root, stderr)
	if !ok {
		return 1
	}
	query := fs.Arg(0)
	for _, a := range fs.Args()[1:] {
		query += " " + a
	}
	hits, err := ws.Search(context.Background(), SearchOptions{Query: query, Regex: *regex, Glob: *glob, Limit: *limit})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "prowl search: %v\n", err)
		return 1
	}
	if *asJSON {
		b, _ := json.MarshalIndent(hits, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(b))
		return 0
	}
	for _, h := range hits {
		_, _ = fmt.Fprintf(stdout, "%s:%d: %s\n", h.Path, h.Line, h.Text)
	}
	return 0
}

func runRead(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("read", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "project directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		_, _ = fmt.Fprintln(stderr, "prowl read: needs a path")
		return 2
	}
	ws, ok := openRoot(fs, *root, stderr)
	if !ok {
		return 1
	}
	start, end := 1, 0
	if fs.NArg() > 1 {
		start, _ = strconv.Atoi(fs.Arg(1))
	}
	if fs.NArg() > 2 {
		end, _ = strconv.Atoi(fs.Arg(2))
	}
	txt, err := ws.ReadRange(fs.Arg(0), start, end)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "prowl read: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprint(stdout, txt)
	return 0
}

func runFiles(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("files", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "project directory")
	glob := fs.String("glob", "", "only files matching this glob")
	limit := fs.Int("limit", 200, "max files")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ws, ok := openRoot(fs, *root, stderr)
	if !ok {
		return 1
	}
	files, err := ws.Files(context.Background(), *glob, *limit)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "prowl files: %v\n", err)
		return 1
	}
	for _, f := range files {
		_, _ = fmt.Fprintln(stdout, f)
	}
	return 0
}

func runWire(args []string, stdout, stderr io.Writer) int {
	target := ""
	onlyInstalled := false
	for _, a := range args {
		switch a {
		case "--installed":
			onlyInstalled = true
		case "--all":
			onlyInstalled = false
		default:
			target = a
		}
	}
	updated, err := WireTools(target, onlyInstalled)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "prowl wire: %v\n", err)
		return 1
	}
	b, _ := json.MarshalIndent(updated, "", "  ")
	_, _ = fmt.Fprintln(stdout, string(b))
	return 0
}

func runUnwire(args []string, stdout, stderr io.Writer) int {
	target := ""
	if len(args) > 0 {
		target = args[0]
	}
	updated, err := UnwireTools(target)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "prowl unwire: %v\n", err)
		return 1
	}
	b, _ := json.MarshalIndent(updated, "", "  ")
	_, _ = fmt.Fprintln(stdout, string(b))
	return 0
}

func runStatus(stdout io.Writer) int {
	b, _ := json.MarshalIndent(ToolStatus(), "", "  ")
	_, _ = fmt.Fprintln(stdout, string(b))
	return 0
}

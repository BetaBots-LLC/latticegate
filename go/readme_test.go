package latticegate_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strings"
	"testing"
)

// Every Go block of README.md is code a test runs: the comment above it
// names the function (an Example with its // Output, a test, or an adapter
// of go/examples that the adapter cases run), and the block must be that
// function's body (or, for "func Name", the whole function) as it is in
// the source.
func TestREADMEBlocksAreTestedCode(t *testing.T) {
	text, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	marked := regexp.MustCompile("(?s)<!-- tested by (\\S+): ([^>]+?) -->\n```go\n(.*?)```")
	blocks := marked.FindAllStringSubmatch(string(text), -1)
	if len(blocks) < 10 {
		t.Fatalf("only %d tested blocks in README.md", len(blocks))
	}
	for _, block := range blocks {
		path, spec, shown := block[1], block[2], block[3]
		want, err := functionText(strings.TrimPrefix(path, "go/"), spec)
		if err != nil {
			t.Errorf("%s: %v", spec, err)
			continue
		}
		if strings.TrimRight(shown, "\n") != want {
			t.Errorf("the README block of %s %s is not the tested code; copy it from the source:\n%s", path, spec, want)
		}
	}
	all := strings.Count(string(text), "```go\n")
	if all != len(blocks) {
		t.Errorf("README.md has %d Go blocks, %d of them tested: mark each with <!-- tested by ... --> (or `go no-run`)",
			all, len(blocks))
	}
}

// functionText returns the body of a function, one tab less indented, or
// with "func Name" the whole function.
func functionText(path, spec string) (string, error) {
	source, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, path, source, parser.ParseComments)
	if err != nil {
		return "", err
	}
	name, whole := strings.CutPrefix(spec, "func ")
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != name {
			continue
		}
		if whole {
			start := files.Position(fn.Pos()).Offset
			if fn.Doc != nil {
				start = files.Position(fn.Type.Pos()).Offset
			}
			return string(source[start:files.Position(fn.End()).Offset]), nil
		}
		body := string(source[files.Position(fn.Body.Lbrace).Offset+2 : files.Position(fn.Body.Rbrace).Offset])
		lines := strings.Split(strings.TrimRight(body, "\n\t"), "\n")
		for i, line := range lines {
			lines[i] = strings.TrimPrefix(line, "\t")
		}
		return strings.Join(lines, "\n"), nil
	}
	return "", os.ErrNotExist
}

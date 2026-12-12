package rest_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TC-2 (citius-server#32): no tracked non-test Go file outside gen/ calls a
// Register*HandlerServer (REST must go through the in-process gRPC
// connection, ADR 0001), and grpc.NewServer appears only inside
// newGRPCServer, so both gRPC servers get the same options (D-12).
// forbidigo skips internal/cmd/server/main/; this scan does not.
func TestNoBypassInNonTestCode(t *testing.T) {
	root := repoRoot(t)
	out, err := exec.Command("git", "-C", root, "ls-files", "*.go").Output()
	require.NoError(t, err)

	handlerServer := regexp.MustCompile(`\bRegister\w+HandlerServer\b`)
	newServer := regexp.MustCompile(`\bgrpc\.NewServer\(`)
	var newServerSites []string
	checked := 0
	for _, f := range strings.Fields(string(out)) {
		if strings.HasSuffix(f, "_test.go") || strings.HasPrefix(f, "gen/") || strings.Contains(f, "/gen/") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, f))
		require.NoError(t, err)
		checked++
		src := stripComments(string(b))
		require.False(t, handlerServer.MatchString(src), "%s calls a Register*HandlerServer", f)
		for _, loc := range newServer.FindAllStringIndex(src, -1) {
			newServerSites = append(newServerSites, f+":"+enclosingFunc(src, loc[0]))
		}
	}
	require.Greater(t, checked, 50, "the scan saw too few files to be meaningful")
	require.Equal(t, []string{"internal/cmd/server/main/run.go:newGRPCServer"}, newServerSites)
}

func repoRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	require.NoError(t, err)
	return strings.TrimSpace(string(out))
}

var (
	lineComment  = regexp.MustCompile(`(?m)//.*$`)
	blockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	funcDecl     = regexp.MustCompile(`(?m)^func (?:\([^)]*\) )?(\w+)`)
)

func stripComments(s string) string {
	return lineComment.ReplaceAllString(blockComment.ReplaceAllString(s, ""), "")
}

// enclosingFunc names the top-level func declared last before offset.
func enclosingFunc(src string, offset int) string {
	name := "<top level>"
	for _, m := range funcDecl.FindAllStringSubmatchIndex(src[:offset], -1) {
		name = src[m[2]:m[3]]
	}
	return name
}

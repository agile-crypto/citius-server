//go:build awslc_fips

package provider_test

import (
	"os/exec"
	"strings"
	"testing"
)

// fipsTestPackages is FIPS_PKGS of the Makefile: every package make ci-fips
// tests with -tags awslc_fips.
var fipsTestPackages = []string{
	"github.com/agile-crypto/citius-server/internal/provider/awslc/...",
	"github.com/agile-crypto/citius-server/internal/provider",
}

// TestFIPSTestBuildHasNoOsslGo: no test binary of the FIPS test build depends
// on ossl-go or on the openssl provider. The FIPS module is unprefixed, so
// ossl-go linked next to it would reach AWS-LC through OpenSSL's names and
// crash.
func TestFIPSTestBuildHasNoOsslGo(t *testing.T) {
	args := append([]string{"list", "-deps", "-test", "-tags", "awslc_fips"}, fipsTestPackages...)
	out, err := exec.Command("go", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	deps := strings.Fields(string(out))
	if len(deps) == 0 {
		t.Fatal("go list -deps listed no package")
	}
	var sawAwslc bool
	for _, dep := range deps {
		if dep == "github.com/agile-crypto/awslc-go/awslc" {
			sawAwslc = true
		}
		if strings.HasPrefix(dep, "github.com/agile-crypto/ossl-go") ||
			dep == "github.com/agile-crypto/citius-server/internal/provider/openssl" {
			t.Errorf("the FIPS test build depends on %s", dep)
		}
	}
	if !sawAwslc {
		t.Error("the FIPS test build does not list awslc-go: the package list is wrong")
	}
}

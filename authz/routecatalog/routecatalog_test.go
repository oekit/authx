package routecatalog

import "testing"

func TestCheckCoverage(t *testing.T) {
	perms := []Perm{
		{Code: "x:release:create", Method: "POST", Path: "/api/v1/release/:id/create"},
		{Code: "x:release:read", Method: "GET", Path: "/api/v1/release/list"},
	}
	routes := []Route{
		{Method: "POST", Path: "/api/v1/release/42/create"},
		{Method: "GET", Path: "/api/v1/release/list"},
		{Method: "POST", Path: "/api/v1/other"},
	}
	rep := CheckCoverage(perms, routes, nil)
	if len(rep.Unregistered) != 1 || rep.Unregistered[0].Path != "/api/v1/other" {
		t.Fatalf("unregistered = %+v", rep.Unregistered)
	}
	if len(rep.Orphan) != 0 {
		t.Fatalf("orphan = %+v", rep.Orphan)
	}
	if rep.ErrIfIncomplete() == nil {
		t.Fatal("incomplete report must return an error")
	}
	rep = CheckCoverage(perms, routes, []string{"/api/v1/other"})
	if rep.ErrIfIncomplete() != nil {
		t.Fatalf("exempt route should clean report: %v", rep.ErrIfIncomplete())
	}
	if !HasPathPrefix("/api/v1/webhook/x", "/api/v1/webhook") || HasPathPrefix("/api/v1/webhookx", "/api/v1/webhook") {
		t.Fatal("segment prefix matching is wrong")
	}
}

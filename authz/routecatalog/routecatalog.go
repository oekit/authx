// Package routecatalog matches HTTP routes against permission entries and checks
// coverage of registered routes.
//
// 生命周期: Experimental
package routecatalog

import (
	"fmt"
	"sort"
	"strings"
)

// Perm is one protected route and its permission code.
type Perm struct {
	Code   string
	Name   string
	Group  string
	Method string
	Path   string
}

// Match reports whether a concrete or templated route matches the permission.
func (p Perm) Match(method, path string) bool {
	return strings.EqualFold(p.Method, method) && pathMatch(p.Path, path)
}

// HasPathPrefix implements segment-level prefix matching.
func HasPathPrefix(path, prefix string) bool {
	if prefix == "" {
		return false
	}
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// MatchAny returns the first matching permission.
func MatchAny(perms []Perm, method, path string) *Perm {
	for i := range perms {
		if perms[i].Match(method, path) {
			return &perms[i]
		}
	}
	return nil
}

func pathMatch(pattern, path string) bool {
	left := strings.Split(strings.Trim(pattern, "/"), "/")
	right := strings.Split(strings.Trim(path, "/"), "/")
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if isParam(left[i]) || isParam(right[i]) {
			if left[i] == "" || right[i] == "" {
				return false
			}
			continue
		}
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func isParam(segment string) bool {
	return strings.HasPrefix(segment, ":") ||
		(strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}"))
}

// Route is a registered route to check.
type Route struct {
	Method string
	Path   string
}

// CoverageReport is the result of comparing a permission catalog with routes.
type CoverageReport struct {
	Unregistered []Route
	Orphan       []Perm
}

func (r CoverageReport) String() string {
	if len(r.Unregistered) == 0 && len(r.Orphan) == 0 {
		return "route catalog coverage is clean"
	}
	var b strings.Builder
	for _, u := range r.Unregistered {
		fmt.Fprintf(&b, "\n  unregistered write route: %s %s", u.Method, u.Path)
	}
	for _, o := range r.Orphan {
		fmt.Fprintf(&b, "\n  orphan catalog entry: %s %s (%s)", o.Method, o.Path, o.Code)
	}
	return strings.TrimPrefix(b.String(), "\n")
}

// ErrIfIncomplete returns an error when unregistered write routes or orphan
// entries exist.
func (r CoverageReport) ErrIfIncomplete() error {
	if len(r.Unregistered) == 0 && len(r.Orphan) == 0 {
		return nil
	}
	return fmt.Errorf("route catalog coverage: %s", r.String())
}

// CheckCoverage checks that every non-GET registered route matches a permission
// and every permission matches at least one registered route.
func CheckCoverage(perms []Perm, routes []Route, exempt []string) CoverageReport {
	rep := CoverageReport{}
	isExempt := func(path string) bool {
		for _, p := range exempt {
			if HasPathPrefix(path, p) {
				return true
			}
		}
		return false
	}
	for _, rt := range routes {
		switch strings.ToUpper(rt.Method) {
		case "POST", "PUT", "DELETE", "PATCH":
		default:
			continue
		}
		if isExempt(rt.Path) {
			continue
		}
		if MatchAny(perms, rt.Method, rt.Path) == nil {
			rep.Unregistered = append(rep.Unregistered, rt)
		}
	}
	for _, p := range perms {
		found := false
		for _, rt := range routes {
			if p.Match(rt.Method, rt.Path) {
				found = true
				break
			}
		}
		if !found {
			rep.Orphan = append(rep.Orphan, p)
		}
	}
	sort.Slice(rep.Unregistered, func(i, j int) bool {
		if rep.Unregistered[i].Path != rep.Unregistered[j].Path {
			return rep.Unregistered[i].Path < rep.Unregistered[j].Path
		}
		return rep.Unregistered[i].Method < rep.Unregistered[j].Method
	})
	return rep
}

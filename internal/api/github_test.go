package api

import (
	"slices"
	"strings"
	"testing"
)

// TestGHForwardHeader: the request headers the GitHub proxy passes on, and with which values.
func TestGHForwardHeader(t *testing.T) {
	const apiHost, gql = "api.github.com", "/graphql"
	for _, c := range []struct {
		host, path, name string
		values           []string
		want             []string
	}{
		// Passed on as they are, on every host, under any spelling of the name.
		{apiHost, "/user", "Accept", []string{"application/vnd.github.raw"}, []string{"application/vnd.github.raw"}},
		{apiHost, "/user", "x-github-api-version", []string{"2022-11-28"}, []string{"2022-11-28"}},
		{apiHost, "/user", "X-Github-Api-Version", []string{"2022-11-28"}, []string{"2022-11-28"}},
		{"github.com", "/acme/web.git/git-upload-pack", "Git-Protocol", []string{"version=2"}, []string{"version=2"}},
		{"uploads.github.com", "/repos/acme/web/releases/1/assets", "Content-Type", []string{"application/zip"}, []string{"application/zip"}},
		{apiHost, "/user", "If-None-Match", []string{`"a"`, `"b"`}, []string{`"a"`, `"b"`}},
		{apiHost, "/user", "Accept", nil, nil},
		// Time-Zone: one zone name, on the API host.
		{apiHost, "/repos/acme/web/contents/a", "Time-Zone", []string{"Europe/Amsterdam"}, []string{"Europe/Amsterdam"}},
		{apiHost, gql, "time-zone", []string{"Etc/UTC"}, []string{"Etc/UTC"}},
		{apiHost, gql, "Time-Zone", []string{"America/Argentina/Buenos_Aires"}, []string{"America/Argentina/Buenos_Aires"}},
		{apiHost, gql, "Time-Zone", []string{"Etc/GMT+1"}, []string{"Etc/GMT+1"}},
		{apiHost, gql, "Time-Zone", []string{"UTC"}, []string{"UTC"}},
		{apiHost, gql, "Time-Zone", []string{"UTC", "Europe/Amsterdam"}, nil},
		{apiHost, gql, "Time-Zone", []string{""}, nil},
		{apiHost, gql, "Time-Zone", []string{"Europe/Amsterdam, UTC"}, nil},
		{apiHost, gql, "Time-Zone", []string{"../etc/passwd"}, nil},
		{apiHost, gql, "Time-Zone", []string{"/Europe"}, nil},
		{apiHost, gql, "Time-Zone", []string{"Europe/"}, nil},
		{apiHost, gql, "Time-Zone", []string{"Europe//Amsterdam"}, nil},
		{apiHost, gql, "Time-Zone", []string{"+01:00"}, nil},
		{apiHost, gql, "Time-Zone", []string{"Europe/Amster dam"}, nil},
		{apiHost, gql, "Time-Zone", []string{"Europe/Amsterdam\r\nX-Evil: 1"}, nil},
		{apiHost, gql, "Time-Zone", []string{strings.Repeat("A", 65)}, nil},
		{"github.com", "/acme/web.git/info/refs", "Time-Zone", []string{"UTC"}, nil},
		{"uploads.github.com", "/user-attachments/assets", "Time-Zone", []string{"UTC"}, nil},
		// GraphQL-Features: listed names, on the GraphQL route only.
		{apiHost, gql, "GraphQL-Features", []string{"merge_queue"}, []string{"merge_queue"}},
		{apiHost, gql, "graphql-features", []string{" merge_queue "}, []string{"merge_queue"}},
		{apiHost, gql, "GraphQL-Features", []string{"merge_queue,merge_queue", "merge_queue"}, []string{"merge_queue"}},
		{apiHost, gql, "GraphQL-Features", []string{"merge_queue, issues_copilot_assignment_api_support"}, []string{"merge_queue"}},
		{apiHost, gql, "GraphQL-Features", []string{"issues_copilot_assignment_api_support"}, nil},
		{apiHost, gql, "GraphQL-Features", []string{"Merge_Queue"}, nil},
		{apiHost, gql, "GraphQL-Features", []string{"merge_queue;x"}, nil},
		{apiHost, gql, "GraphQL-Features", []string{"merge_queue x"}, nil},
		{apiHost, gql, "GraphQL-Features", []string{""}, nil},
		{apiHost, "/graphql/", "GraphQL-Features", []string{"merge_queue"}, nil},
		{apiHost, "/GraphQL", "GraphQL-Features", []string{"merge_queue"}, nil},
		{apiHost, "/repos/acme/web", "GraphQL-Features", []string{"merge_queue"}, nil},
		{"github.com", gql, "GraphQL-Features", []string{"merge_queue"}, nil},
		{"uploads.github.com", gql, "GraphQL-Features", []string{"merge_queue"}, nil},
		// Everything else is dropped.
		{apiHost, gql, "Authorization", []string{"token x"}, nil},
		{apiHost, gql, "Cookie", []string{"a=b"}, nil},
		{apiHost, gql, "X-Http-Method-Override", []string{"DELETE"}, nil},
		{apiHost, gql, "X-GitHub-OTP", []string{"123456"}, nil},
		{apiHost, gql, "X-Github-Next-Global-Id", []string{"1"}, nil},
		{apiHost, gql, "X-Gh-Cache-Ttl", []string{"30s"}, nil},
		{apiHost, gql, "Host", []string{"evil.example"}, nil},
		{apiHost, gql, "X-Forwarded-For", []string{"192.0.2.1"}, nil},
		{apiHost, gql, "X-Forwarded-Host", []string{"evil.example"}, nil},
		{apiHost, gql, "Content-Length", []string{"0"}, nil},
		{apiHost, gql, "Transfer-Encoding", []string{"chunked"}, nil},
		{apiHost, gql, "X-Aqmas-Grant", []string{"g"}, nil},
		{apiHost, gql, "Accept ", []string{"x"}, nil},
		{apiHost, gql, "", []string{"x"}, nil},
	} {
		if got := GHForwardHeader(c.host, c.path, c.name, c.values); !slices.Equal(got, c.want) {
			t.Errorf("%s%s %s: %q -> %q, want %q", c.host, c.path, c.name, c.values, got, c.want)
		}
	}
	// What is returned is not the caller's slice.
	in := []string{"a"}
	if out := GHForwardHeader(apiHost, "/user", "Accept", in); len(out) != 1 || &out[0] == &in[0] {
		t.Error("the values are not copied")
	}
}

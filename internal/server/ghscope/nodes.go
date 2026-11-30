package ghscope

import (
	"encoding/json"
	"errors"
	"strings"
)

// NodesQuery is the GraphQL query a Resolver sends (with the owner's token, as
// {"query": NodesQuery, "variables": {"ids": [...]}}) to resolve node IDs; ParseNodes reads its
// answer. At most 100 IDs a call (GitHub's limit for nodes).
const NodesQuery = `query AqmasNodes($ids: [ID!]!) { nodes(ids: $ids) { __typename id ` +
	`... on Repository { nameWithOwner } ` +
	`... on RepositoryNode { repository { nameWithOwner } } ` +
	`... on Actor { login } ` +
	`... on Organization { login } ` +
	`... on Team { organization { login } } } }`

// ParseNodes reads the answer to NodesQuery. IDs GitHub could not resolve (null entries, or
// absent) are left out of the map.
func ParseNodes(body []byte) (map[string]Node, error) {
	var out struct {
		Data struct {
			Nodes []*struct {
				Typename      string `json:"__typename"`
				ID            string `json:"id"`
				NameWithOwner string `json:"nameWithOwner"`
				Repository    *struct {
					NameWithOwner string `json:"nameWithOwner"`
				} `json:"repository"`
				Login        string `json:"login"`
				Organization *struct {
					Login string `json:"login"`
				} `json:"organization"`
			} `json:"nodes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, errors.New("unreadable nodes answer")
	}
	m := map[string]Node{}
	for _, n := range out.Data.Nodes {
		if n == nil || n.ID == "" || n.Typename == "" {
			continue
		}
		x := Node{Type: n.Typename, Login: strings.ToLower(n.Login)}
		switch {
		case n.Typename == "Repository":
			x.Repository = strings.ToLower(n.NameWithOwner)
		case n.Repository != nil:
			x.Repository = strings.ToLower(n.Repository.NameWithOwner)
		}
		if n.Typename == "Team" && n.Organization != nil {
			x.Login = strings.ToLower(n.Organization.Login)
		}
		m[n.ID] = x
	}
	return m, nil
}

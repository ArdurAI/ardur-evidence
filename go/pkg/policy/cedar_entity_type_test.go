package policy

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestCedarEngine_RejectsInvalidEntityTypesBeforeAuthorization(t *testing.T) {
	ctx := context.Background()
	engine := NewCedarEngine()
	defer engine.Close()

	// Any request that reaches authorization would be permitted.
	compiled, err := engine.Compile(ctx, "permit(principal, action, resource);")
	if err != nil {
		t.Fatal(err)
	}
	user := EntityRef{Type: "App::User", ID: "alice"}
	action := EntityRef{Type: "Action", ID: "read"}
	file := EntityRef{Type: "App::File", ID: "report"}
	valid := AuthzRequest{Principal: user, Action: action, Resource: file}
	result, err := engine.Evaluate(ctx, compiled, nil, valid)
	if err != nil || result == nil || result.Decision != DecisionAllow {
		t.Fatalf("valid request: got %+v, %v, want allow", result, err)
	}

	for _, tc := range []struct{ name, value string }{
		{"empty", ""},
		{"space", "App User"},
		{"leading separator", "::User"},
		{"trailing separator", "App::"},
		{"empty component", "App::::User"},
		{"reserved component", "App::if"},
		{"quote", `Us"er`},
		{"newline", "Us\ner"},
		{"policy text", `User" } permit(principal, action, resource); //`},
		{"long unterminated path", strings.Repeat("A", 1<<16) + "::"},
		{"non-ASCII", "Usér"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := EntityRef{Type: tc.value, ID: "bad"}
			for _, field := range []struct {
				name     string
				request  AuthzRequest
				entities []Entity
			}{
				{"principal type", AuthzRequest{Principal: bad, Action: action, Resource: file}, nil},
				{"action type", AuthzRequest{Principal: user, Action: bad, Resource: file}, nil},
				{"resource type", AuthzRequest{Principal: user, Action: action, Resource: bad}, nil},
				{"entities[0] entity type", valid, []Entity{{UID: bad}}},
				{"entities[0].parents[0] parent type", valid, []Entity{{UID: user, Parents: []EntityRef{bad}}}},
			} {
				t.Run(field.name, func(t *testing.T) {
					got, err := engine.Evaluate(ctx, compiled, field.entities, field.request)
					if got != nil {
						t.Fatalf("got decision %s, want no result", got.Decision)
					}
					if !errors.Is(err, ErrInvalidRequest) || !strings.Contains(err.Error(), field.name) {
						t.Fatalf("got %v, want ErrInvalidRequest naming %s", err, field.name)
					}
				})
			}
		})
	}
}

func TestCedarEngine_SetEntitiesRejectsInvalidTypesAtomically(t *testing.T) {
	ctx := context.Background()
	engine := NewCedarEngine()
	defer engine.Close()
	compiled, err := engine.Compile(ctx, `permit(principal in Group::"staff", action, resource);`)
	if err != nil {
		t.Fatal(err)
	}
	user := EntityRef{Type: "App::User", ID: "alice"}
	group := EntityRef{Type: "Group", ID: "staff"}
	if err := engine.SetEntities([]Entity{{UID: user, Parents: []EntityRef{group}}}); err != nil {
		t.Fatal(err)
	}
	request := AuthzRequest{
		Principal: user,
		Action:    EntityRef{Type: "Action", ID: "read"},
		Resource:  EntityRef{Type: "App::File", ID: "report"},
	}
	bad := EntityRef{Type: "Bad Type", ID: "bad"}
	for _, tc := range []struct {
		field  string
		entity Entity
	}{
		{"entities[1] entity type", Entity{UID: bad}},
		{"entities[1].parents[1] parent type", Entity{UID: group, Parents: []EntityRef{user, bad}}},
	} {
		t.Run(tc.field, func(t *testing.T) {
			// The first replacement would remove the user's group membership.
			err := engine.SetEntities([]Entity{{UID: user}, tc.entity})
			if !errors.Is(err, ErrInvalidRequest) || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("got %v, want ErrInvalidRequest naming %s", err, tc.field)
			}
			got, err := engine.Evaluate(ctx, compiled, nil, request)
			if err != nil || got == nil || got.Decision != DecisionAllow {
				t.Fatalf("previous membership lost: got %+v, %v", got, err)
			}
		})
	}
}

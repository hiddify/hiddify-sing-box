package rule

import (
	"regexp"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
)

var _ RuleItem = (*AuthUserRegexItem)(nil)

// AuthUserRegexItem matches the name of the inbound user. With it a rule can cover a group of users by a part of their name, so users can
// join and leave the group while the box runs: only the users of the inbound change, not the rules.
type AuthUserRegexItem struct {
	matchers    []*regexp.Regexp
	description string
}

func NewAuthUserRegexItem(expressions []string) (*AuthUserRegexItem, error) {
	matchers := make([]*regexp.Regexp, 0, len(expressions))
	for i, expression := range expressions {
		matcher, err := regexp.Compile(expression)
		if err != nil {
			return nil, E.Cause(err, "parse expression ", i)
		}
		matchers = append(matchers, matcher)
	}
	return &AuthUserRegexItem{matchers, "auth_user_regex=[" + strings.Join(expressions, " ") + "]"}, nil
}

func (r *AuthUserRegexItem) Match(metadata *adapter.InboundContext) bool {
	// Without a user there is nobody to match, also for an expression that takes everything.
	if metadata.User == "" {
		return false
	}
	for _, matcher := range r.matchers {
		if matcher.MatchString(metadata.User) {
			return true
		}
	}
	return false
}

func (r *AuthUserRegexItem) String() string {
	return r.description
}

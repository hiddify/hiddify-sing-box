package vk

import (
	"fmt"
	"net/url"

	"github.com/sagernet/sing/common/logger"
)

const (
	vkMethodBase       = "https://web.api.vk.ru/method/" // where VK's web client calls the API
	vkLegacyMethodBase = "https://api.vk.ru/method/"
	vkErrorAuth        = 5 // the token is not accepted
)

// vkMethods calls the methods of VK's API with an anonymous token. It asks the address of the
// web client, and the general one, with the token in a header, when that does not answer as the
// API does or does not take the token: that is how it was asked before.
type vkMethods struct {
	config *vkAuthConfig
	token  string
	post   func(targetURL string, form url.Values, headers map[string]string) (map[string]any, error)
	legacy bool // the first address failed: the later calls go straight to the second
	logger logger.ContextLogger
}

func (m *vkMethods) call(method string, form url.Values) (map[string]any, error) {
	if !m.legacy {
		result, err := m.callWeb(method, form)
		if err == nil {
			return result, nil
		}
		m.logger.Warn(fmt.Sprintf("vk-auth: %s on the web address: %v, trying the general one", method, err))
		m.legacy = true
	}
	return m.post(vkLegacyMethodBase+method, vkForm(form, "v", m.config.ApiVersion), map[string]string{"Authorization": "Bearer " + m.token})
}

func (m *vkMethods) callWeb(method string, form url.Values) (map[string]any, error) {
	query := url.Values{"v": {m.config.ApiVersion}, "client_id": {m.config.AppID}}
	result, err := m.post(vkMethodBase+method+"?"+query.Encode(), vkForm(form, "access_token", m.token), nil)
	if err != nil {
		return nil, err
	}
	if failure, isError := result["error"].(map[string]any); isError {
		if code, _ := failure["error_code"].(float64); int(code) == vkErrorAuth {
			return nil, vkError(failure)
		}
		return result, nil
	}
	if _, hasResponse := result["response"]; !hasResponse {
		return nil, fmt.Errorf("not an answer of the API")
	}
	return result, nil
}

func vkForm(form url.Values, key, value string) url.Values {
	filled := url.Values{key: {value}}
	for name, values := range form {
		filled[name] = values
	}
	return filled
}

// vkError is what VK says of a failed call, without the parameters it repeats there: the join
// link is the key of the tunnel, and the token is a login.
func vkError(failure map[string]any) error {
	return fmt.Errorf("VK API error %v: %v", failure["error_code"], failure["error_msg"])
}

package masque

import (
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/masque"
	E "github.com/sagernet/sing/common/exceptions"
)

// ValidateConnectOptions fails a MASQUE config whose connect settings cannot work (server names,
// opener, data check), so that it fails when it loads: the masque outbound checks its own, and
// the warp endpoint can check its masque block with it.
func ValidateConnectOptions(options option.MASQUEOutboundOptions) error {
	return validateConnectOptions(options)
}

func validateConnectOptions(options option.MASQUEOutboundOptions) error {
	if err := validateServerNames(options); err != nil {
		return err
	}
	if _, err := tunnelOpener(options); err != nil {
		return err
	}
	if _, err := dataCheckOptions(options); err != nil {
		return err
	}
	return nil
}

// tunnelOpener is the opener of options' HTTP/3 connections and probes.
func tunnelOpener(options option.MASQUEOutboundOptions) (masque.Opener, error) {
	return masque.ParseOpener(options.Opener, options.OpenerWait.Build(), options.OpenerRefresh.Build())
}

// dataCheckOptions are the settings of options' data check, with the defaults filled in; off
// without data_check.enabled.
func dataCheckOptions(options option.MASQUEOutboundOptions) (masque.DataCheckOptions, error) {
	check := options.DataCheck
	if check == nil || !check.Enabled {
		return masque.DataCheckOptions{}, nil
	}
	result := masque.DataCheckOptions{
		Enabled:   true,
		Timeout:   check.Timeout.Build(),
		Answers:   check.Answers,
		Resend:    check.Resend.Build(),
		Resolvers: check.Resolvers,
	}
	if result.Timeout == 0 {
		result.Timeout = masque.DefaultDataCheckTimeout
	}
	if result.Answers == 0 {
		result.Answers = masque.DefaultDataCheckAnswers
	}
	if result.Resend == 0 {
		result.Resend = masque.DefaultDataCheckResend
	}
	if result.Timeout < 0 || result.Answers < 0 || result.Resend < 0 {
		return masque.DataCheckOptions{}, E.New("masque: data_check: timeout, answers and resend cannot be negative")
	}
	for _, resolver := range result.Resolvers {
		if !resolver.IsValid() {
			return masque.DataCheckOptions{}, E.New("masque: data_check: a resolver is no IP address")
		}
	}
	return result, nil
}

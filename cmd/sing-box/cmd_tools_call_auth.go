//go:build with_call

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/call/bale"
	"github.com/sagernet/sing-box/transport/call/soroush"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"

	"github.com/spf13/cobra"
)

var (
	commandCallAuthFlagPlatform string
	commandCallAuthFlagPhone    string
	commandCallAuthFlagName     string
)

var commandCallAuth = &cobra.Command{
	Use:   "call-auth",
	Short: "Register or sign in to a call tunnel platform (soroush, bale) and print a session token",
	Run: func(cmd *cobra.Command, args []string) {
		if err := runCallAuth(); err != nil {
			log.Fatal(err)
		}
	},
}

func init() {
	commandCallAuth.Flags().StringVarP(&commandCallAuthFlagPlatform, "platform", "p", "", "Call platform: soroush or bale")
	commandCallAuth.Flags().StringVar(&commandCallAuthFlagPhone, "phone", "", "Phone number (e.g. +989123456789 or 09123456789)")
	commandCallAuth.Flags().StringVar(&commandCallAuthFlagName, "name", "Hiddify", "Display name if registering a new account")
	commandTools.AddCommand(commandCallAuth)
}

func runCallAuth() error {
	reader := bufio.NewReader(os.Stdin)
	platform := strings.ToLower(strings.TrimSpace(commandCallAuthFlagPlatform))
	if platform == "" {
		var err error
		platform, err = promptLine(reader, "Platform (soroush / bale): ")
		if err != nil {
			return err
		}
		platform = strings.ToLower(platform)
	}
	if platform != "soroush" && platform != "bale" {
		return fmt.Errorf("unsupported call-auth platform %q (use soroush or bale)", platform)
	}

	phone := strings.TrimSpace(commandCallAuthFlagPhone)
	if phone == "" {
		var err error
		phone, err = promptLine(reader, "Phone number (e.g. +989123456789): ")
		if err != nil {
			return err
		}
	}

	var dialer N.Dialer
	if commandToolsFlagOutbound != "" {
		instance, err := createPreStartedClient()
		if err != nil {
			return err
		}
		defer instance.Close()
		dialer, err = createDialer(instance, commandToolsFlagOutbound)
		if err != nil {
			return err
		}
	}

	var sessionStr string
	var err error
	switch platform {
	case "soroush":
		sessionStr, err = authSoroush(reader, phone, commandCallAuthFlagName, dialer)
	case "bale":
		sessionStr, err = authBale(reader, phone, commandCallAuthFlagName, dialer)
	}
	if err != nil {
		return err
	}

	fmt.Println("\nAuthentication succeeded! Add this `session` to your call inbound/outbound config:")
	fmt.Println(sessionStr)

	sampleIn, _ := json.MarshalIndent(map[string]any{
		"type":     "call",
		"tag":      "call-in",
		"platform": platform,
		"mode":     "dc",
		"session":  sessionStr,
	}, "", "  ")
	sampleOut, _ := json.MarshalIndent(map[string]any{
		"type":      "call",
		"tag":       "call-out",
		"platform":  platform,
		"mode":      "dc",
		"join_link": "<join_link from server log>",
		"session":   sessionStr,
	}, "", "  ")
	fmt.Println("\nServer (inbound) example:")
	fmt.Println(string(sampleIn))
	fmt.Println("\nClient (outbound) example:")
	fmt.Println(string(sampleOut))
	return nil
}

func authSoroush(reader *bufio.Reader, phone, name string, dialer N.Dialer) (string, error) {
	ctx, cancel := context.WithTimeout(globalCtx, 30*time.Second)
	state, err := soroush.SendCode(ctx, phone, dialer, logger.NOP())
	cancel()
	if err != nil {
		return "", err
	}
	fmt.Printf("Verification code sent to %s on Soroush Plus.\n", state.Phone)
	code, err := promptLine(reader, "Enter verification code: ")
	if err != nil {
		return "", err
	}

	ctx2, cancel2 := context.WithTimeout(globalCtx, 30*time.Second)
	sess, err := soroush.SignIn(ctx2, state, code, dialer, logger.NOP())
	cancel2()
	if errors.Is(err, soroush.ErrSignUpRequired) {
		if strings.TrimSpace(name) == "" {
			name, err = promptLine(reader, "New account detected. Enter display name: ")
			if err != nil {
				return "", err
			}
		}
		ctx3, cancel3 := context.WithTimeout(globalCtx, 30*time.Second)
		sess, err = soroush.SignUp(ctx3, state, name, "", dialer, logger.NOP())
		cancel3()
	}
	return sess, err
}

func authBale(reader *bufio.Reader, phone, name string, dialer N.Dialer) (string, error) {
	ctx, cancel := context.WithTimeout(globalCtx, 30*time.Second)
	state, err := bale.StartAuth(ctx, phone, dialer)
	cancel()
	if err != nil {
		return "", err
	}
	fmt.Printf("Verification code sent to %s on Bale.\n", state.Phone)
	code, err := promptLine(reader, "Enter verification code: ")
	if err != nil {
		return "", err
	}

	ctx2, cancel2 := context.WithTimeout(globalCtx, 30*time.Second)
	sess, err := bale.ValidateCode(ctx2, state, code)
	cancel2()
	if errors.Is(err, bale.ErrTwoFactorRequired) {
		pwd, pErr := promptLine(reader, "Two-factor password required: ")
		if pErr != nil {
			return "", pErr
		}
		ctx3, cancel3 := context.WithTimeout(globalCtx, 30*time.Second)
		sess, err = bale.ValidatePassword(ctx3, state, pwd)
		cancel3()
	} else if errors.Is(err, bale.ErrSignUpRequired) {
		if strings.TrimSpace(name) == "" {
			name, err = promptLine(reader, "New account detected. Enter display name: ")
			if err != nil {
				return "", err
			}
		}
		ctx3, cancel3 := context.WithTimeout(globalCtx, 30*time.Second)
		sess, err = bale.SignUp(ctx3, state, name)
		cancel3()
	}
	return sess, err
}

func promptLine(reader *bufio.Reader, prompt string) (string, error) {
	fmt.Print(prompt)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

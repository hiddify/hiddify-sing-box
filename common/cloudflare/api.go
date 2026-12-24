package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/tidwall/gjson"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type CloudflareApi struct {
	client http.Client
}

const baseUrl = "https://api.cloudflareclient.com/v0i1909051800/"

// NewCloudflareApiDetour is the WARP API through detour. ctx, the box's, gives the certificates to
// trust: an Android older than 7.1.1 does not know the issuer of the API's own. //H
func NewCloudflareApiDetour(ctx context.Context, detour N.Dialer) *CloudflareApi {
	opts := make([]CloudflareApiOption, 0, 2)
	if detour != nil {
		opts = append(opts, WithDialContext(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return detour.DialContext(ctx, network, M.ParseSocksaddr(addr))
		}))
	}
	opts = append(opts, withCertificateStore(ctx)) //H
	return NewCloudflareApi(opts...)
}
func NewCloudflareApi(opts ...CloudflareApiOption) *CloudflareApi {
	api := &CloudflareApi{http.Client{Timeout: 30 * time.Second}}
	for _, opt := range opts {
		opt(api)
	}
	return api
}

func (api *CloudflareApi) CreateProfile(ctx context.Context, publicKey string) (*CloudflareProfile, error) {
	request, err := http.NewRequest("POST", baseUrl+"reg", strings.NewReader(
		fmt.Sprintf(
			"{\"install_id\":\"\",\"tos\":\"%s\",\"key\":\"%s\",\"fcm_token\":\"\",\"type\":\"ios\",\"locale\":\"en_US\"}",
			time.Now().Format("2006-01-02T15:04:05.000Z"),
			publicKey,
		),
	))
	if err != nil {
		return nil, err
	}
	response, err := api.client.Do(request.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return nil, fmt.Errorf("status code is not 200")
	}
	content, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	profile := new(CloudflareProfile)
	return profile, json.NewDecoder(strings.NewReader(gjson.Get(string(content), "result").Raw)).Decode(profile)
}

func (api *CloudflareApi) GetProfile(ctx context.Context, authToken string, id string) (*CloudflareProfile, error) {
	request, err := http.NewRequest("GET", baseUrl+"reg/"+id, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+authToken)
	response, err := api.client.Do(request.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return nil, &StatusError{Operation: "get WARP device", Code: response.StatusCode} //H: tells a refused device from a network failure
	}
	content, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	profile := new(CloudflareProfile)
	return profile, json.NewDecoder(strings.NewReader(gjson.Get(string(content), "result").Raw)).Decode(profile)
}

func (api *CloudflareApi) UpdateAccount(ctx context.Context, profile *CloudflareProfile, license string) (*CloudflareProfile, error) {
	deviceId := profile.ID
	authToken := profile.Token
	request, err := http.NewRequest("POST", fmt.Sprint(baseUrl, "reg/", deviceId, "/account"), strings.NewReader(
		fmt.Sprintf("{\"license\":\"%s\"}", license),
	))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+authToken)
	response, err := api.client.Do(request.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return nil, fmt.Errorf("status code is not 200")
	}
	content, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	ia := new(IdentityAccount)
	if err := json.Unmarshal([]byte(content), ia); err != nil {
		return nil, err
	}

	profile.Account = *ia
	return profile, nil
}

func (api *CloudflareApi) CreateProfileLicense(ctx context.Context, privateKey string, license string) (*CloudflareProfile, error) {
	var wgKey wgtypes.Key
	var err error
	if privateKey != "" {
		wgKey, err = wgtypes.ParseKey(privateKey)
		if err != nil {

			return nil, err
		}
	} else {
		wgKey, err = wgtypes.GeneratePrivateKey()
		if err != nil {

			return nil, err
		}
	}
	profile, err := api.CreateProfile(ctx, wgKey.PublicKey().String())
	if err != nil {
		return nil, err
	}
	profile.Config.PrivateKey = wgKey.String()
	if license == "" {
		return profile, nil
	}
	return api.UpdateAccount(ctx, profile, license)
}

func (api *CloudflareApi) DeleteProfile(ctx context.Context, profile *CloudflareProfile) error {
	request, err := http.NewRequest("DELETE", fmt.Sprint(baseUrl, "reg/", profile.ID), nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+profile.Token)
	response, err := api.client.Do(request.WithContext(ctx))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return fmt.Errorf("status code is not 200")
	}
	return nil
}

type DeviceUpdate struct {
	Name    string `json:"name"`
	Key     string `json:"key"`
	KeyType string `json:"key_type"`
	TunType string `json:"tunnel_type"`
}

func (api *CloudflareApi) GetProfile4471(ctx context.Context, authToken string, id string) (*CloudflareProfile, error) {
	request, err := http.NewRequest("GET", ApiUrl+"/"+ApiVersion+"/reg/"+id, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range Headers {
		request.Header.Set(k, v)
	}
	request.Header.Set("Authorization", "Bearer "+authToken)
	response, err := api.client.Do(request.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status code is not 200")
	}
	profile := new(CloudflareProfile)
	return profile, json.NewDecoder(response.Body).Decode(profile)
}

func (api *CloudflareApi) EnrollKey(ctx context.Context, authToken string, id string, keyType, tunType, publicKey string) (*CloudflareProfile, error) {
	deviceUpdate := DeviceUpdate{
		Name:    "PC",
		Key:     publicKey,
		KeyType: keyType,
		TunType: tunType,
	}
	jsonData, err := json.Marshal(deviceUpdate)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal json: %v", err)
	}
	request, err := http.NewRequest("PATCH", ApiUrl+"/"+ApiVersion+"/reg/"+id, bytes.NewBuffer(jsonData))
	if err != nil {
		return nil, err
	}
	for k, v := range Headers {
		request.Header.Set(k, v)
	}
	request.Header.Set("Authorization", "Bearer "+authToken)
	response, err := api.client.Do(request.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to enroll key: %v", response.StatusCode)
	}
	profile := new(CloudflareProfile)
	return profile, json.NewDecoder(response.Body).Decode(profile)
}

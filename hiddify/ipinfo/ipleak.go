package ipinfo

import (
	"context"
	"strings"

	N "github.com/sagernet/sing/common/network"
)

// IpLeakProvider asks ipleak.net, whose JSON gives the network (as_number, isp_name) along with
// the address and the place.
type IpLeakProvider struct {
	BaseProvider
}

func NewIpLeakProvider() *IpLeakProvider {
	return &IpLeakProvider{
		BaseProvider: BaseProvider{URL: "https://ipleak.net/json/"},
	}
}

func (p *IpLeakProvider) GetIPInfo(ctx context.Context, dialer N.Dialer) (*IpInfo, uint16, error) {
	info := &IpInfo{}
	data, t, err := p.fetchData(ctx, dialer)
	if err != nil {
		return nil, t, err
	}
	if ip, ok := data["ip"].(string); ok {
		info.IP = ip
	}
	if countryCode, ok := data["country_code"].(string); ok {
		info.CountryCode = strings.ToUpper(countryCode)
	}
	if region, ok := data["region_name"].(string); ok {
		info.Region = region
	}
	if city, ok := data["city_name"].(string); ok {
		info.City = city
	}
	if asn, ok := data["as_number"].(float64); ok {
		info.ASN = int(asn)
	}
	if org, ok := data["isp_name"].(string); ok {
		info.Org = org
	}
	if latitude, ok := data["latitude"].(float64); ok {
		info.Latitude = latitude
	}
	if longitude, ok := data["longitude"].(float64); ok {
		info.Longitude = longitude
	}
	if postalCode, ok := data["postal_code"].(string); ok {
		info.PostalCode = postalCode
	}
	return info, t, nil
}

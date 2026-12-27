# Japan-only VPN Gate provider

An updated public **proxy provider** for Mihomo clients with native OpenVPN support (1.19.34+). It is not a standalone proxy service. It contains no personal airport/subscription credentials. Use your own authorized working upstream, and keep its URL local. Do not use this public volunteer network for important accounts, payment or sensitive data.

- Provider (after a successful publish): https://raw.githubusercontent.com/jxbdnxkjd/jp-vpngate-sub/main/jp-provider.yaml
- Last successful generation: [status.json](status.json)
- [Local profile template](local-template.yaml): save a local copy and replace the airport provider URL only on your own device. Import the edited YAML into Clash, select an authorized upstream in 前置, then test 日本自动 / 日本家宽.
- A scheduled GitHub Actions workflow attempts a refresh every four hours. The last successful file stays in place if the node list or IP classification fails. Scheduled jobs can be delayed or disabled by GitHub.
- Only Japanese public VPN Gate IPv4 records with matching literal remote addresses, TCP and known non-hosting/non-proxy classification are included. No fallback to other countries, datacenter or unclassified exits.
- IP database labels and advertised endpoints do not establish residential ownership or live end-to-end connectivity. The user must test through their own upstream and confirm the exit IP. Volunteer nodes may disappear abruptly. VPN Gate records connection information; see its [anti-abuse policy](https://www.vpngate.net/en/about_abuse.aspx).
- Based on [vpngate-auto-sub](https://github.com/erick-hj010/vpngate-auto-sub), MIT license. Included source and copyright notice retained in LICENSE. Public client authentication material comes only from official VPN Gate APIs.

No VPS, paid services, or public forwarding server is deployed.

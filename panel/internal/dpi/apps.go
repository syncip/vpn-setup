package dpi

import (
	"net/netip"
	"regexp"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// App: eine Anwendung bzw. ein Dienst, erkannt am Servernamen, an der Zieladresse oder am Protokoll.
type App struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Cat  string `json:"cat"`
}

// Cats: Kategorien in der Reihenfolge der Anzeige.
var Cats = [][2]string{
	{"video", "Video & Streaming"}, {"music", "Musik & Audio"}, {"social", "Soziale Netze"}, {"chat", "Nachrichten & Anrufe"},
	{"game", "Spiele"}, {"ai", "KI-Dienste"}, {"work", "Arbeit & Cloud"}, {"dev", "Entwicklung"}, {"shop", "Einkaufen & Bezahlen"},
	{"news", "Nachrichten & Wissen"}, {"update", "System & Updates"}, {"ads", "Werbung & Tracker"}, {"cdn", "Inhaltsnetze (CDN)"},
	{"p2p", "Tauschbörsen"}, {"vpn", "VPN & Tunnel"}, {"net", "Netzwerkdienste"}, {"web", "Sonstiges Web"}, {"other", "Nicht erkannt"},
}

type appDef struct{ id, name, cat, domains string }

// Reihenfolge egal: Es gewinnt der längste passende Domain-Eintrag.
var defs = []appDef{
	{"youtube", "YouTube", "video", "youtube.com googlevideo.com ytimg.com youtu.be youtube-nocookie.com youtubei.googleapis.com youtube.googleapis.com yt3.ggpht.com"},
	{"netflix", "Netflix", "video", "netflix.com netflix.net nflxvideo.net nflximg.net nflximg.com nflxext.com nflxso.net"},
	{"primevideo", "Prime Video", "video", "primevideo.com aiv-cdn.net aiv-delivery.net amazonvideo.com pv-cdn.net atv-ps.amazon.com atv-ext.amazon.com"},
	{"disney", "Disney+", "video", "disneyplus.com disney-plus.net dssott.com bamgrid.com dssedge.com disneystreaming.com"},
	{"twitch", "Twitch", "video", "twitch.tv ttvnw.net jtvnw.net twitchcdn.net live-video.net"},
	{"appletv", "Apple TV+", "video", "tv.apple.com hls.itunes.apple.com hls-amt.itunes.apple.com play-edge.itunes.apple.com"},
	{"dazn", "DAZN", "video", "dazn.com dazn-api.com daznservices.com indazn.com"},
	{"sky", "Sky / WOW", "video", "sky.de skygo.de wowtv.de sky.com nowtv.com"},
	{"ard", "ARD", "video", "ard.de ardmediathek.de daserste.de tagesschau.de ndr.de wdr.de br.de swr.de mdr.de rbb-online.de"},
	{"zdf", "ZDF", "video", "zdf.de zdf-cdn.live.cellular.de 3sat.de zdfheute.de"},
	{"rtl", "RTL+", "video", "rtlplus.com tvnow.de rtlplus.de rtl.de"},
	{"joyn", "Joyn", "video", "joyn.de joyn.net"},
	{"hbomax", "HBO Max", "video", "max.com hbomax.com hbo.com discomax.com"},
	{"paramount", "Paramount+", "video", "paramountplus.com pplusstatic.com cbsivideo.com"},
	{"hulu", "Hulu", "video", "hulu.com hulustream.com huluim.com"},
	{"crunchyroll", "Crunchyroll", "video", "crunchyroll.com vrv.co"},
	{"plex", "Plex", "video", "plex.tv plex.direct plexapp.com"},
	{"vimeo", "Vimeo", "video", "vimeo.com vimeocdn.com"},
	{"bbc", "BBC", "video", "bbc.co.uk bbc.com bbci.co.uk bbctvapps.co.uk"},
	{"waipu", "waipu.tv", "video", "waipu.tv"},
	{"zattoo", "Zattoo", "video", "zattoo.com zahs.tv"},
	{"spotify", "Spotify", "music", "spotify.com scdn.co spotifycdn.com spotify.link pscdn.co"},
	{"applemusic", "Apple Music", "music", "music.apple.com aod.itunes.apple.com audio.itunes.apple.com"},
	{"deezer", "Deezer", "music", "deezer.com dzcdn.net"},
	{"soundcloud", "SoundCloud", "music", "soundcloud.com sndcdn.com"},
	{"tidal", "Tidal", "music", "tidal.com tidalhifi.com"},
	{"audible", "Audible", "music", "audible.com audible.de"},
	{"tiktok", "TikTok", "social", "tiktok.com tiktokcdn.com tiktokv.com tiktokcdn-us.com tiktokcdn-eu.com ttwstatic.com tiktokv.eu tiktokw.eu ibytedtos.com byteoversea.com ibyteimg.com muscdn.com musical.ly bytefcdn-oversea.com"},
	{"instagram", "Instagram", "social", "instagram.com cdninstagram.com ig.me threads.net threads.com"},
	{"facebook", "Facebook", "social", "facebook.com fbcdn.net facebook.net fb.com fbsbx.com fb.watch"},
	{"x", "X (Twitter)", "social", "x.com twitter.com twimg.com t.co"},
	{"reddit", "Reddit", "social", "reddit.com redd.it redditmedia.com redditstatic.com"},
	{"snapchat", "Snapchat", "social", "snapchat.com sc-cdn.net snap-dev.net snapkit.co sc-gw.com sc-prod.net snapads.com"},
	{"pinterest", "Pinterest", "social", "pinterest.com pinterest.de pinimg.com"},
	{"linkedin", "LinkedIn", "social", "linkedin.com licdn.com lnkd.in"},
	{"vk", "VK", "social", "vk.com userapi.com vkuservideo.net vk.ru"},
	{"bluesky", "Bluesky", "social", "bsky.app bsky.network bsky.social"},
	{"weibo", "Weibo", "social", "weibo.com weibo.cn sinaimg.cn"},
	{"whatsapp", "WhatsApp", "chat", "whatsapp.com whatsapp.net wa.me"},
	{"messenger", "Messenger", "chat", "messenger.com m.me edge-chat.facebook.com edge-mqtt.facebook.com"},
	{"telegram", "Telegram", "chat", "telegram.org t.me telegram.me tdesktop.com telegra.ph cdn-telegram.org"},
	{"signal", "Signal", "chat", "signal.org whispersystems.org signal.art"},
	{"discord", "Discord", "chat", "discord.com discord.gg discordapp.com discordapp.net discord.media"},
	{"wechat", "WeChat / QQ", "chat", "wechat.com weixin.qq.com wx.qq.com qq.com qpic.cn gtimg.com weixinbridge.com"},
	{"threema", "Threema", "chat", "threema.ch"},
	{"viber", "Viber", "chat", "viber.com"},
	{"line", "LINE", "chat", "line.me line-scdn.net line-apps.com"},
	{"facetime", "iMessage / FaceTime", "chat", "ess.apple.com facetime.apple.com identity.apple.com"},
	{"zoom", "Zoom", "work", "zoom.us zoom.com zoomcdn.com zoomgov.com"},
	{"teams", "Microsoft Teams", "work", "teams.microsoft.com teams.live.com teams.cloud.microsoft skype.com lync.com trouter.io"},
	{"meet", "Google Meet", "work", "meet.google.com meetings.googleapis.com"},
	{"webex", "Webex", "work", "webex.com wbx2.com ciscospark.com"},
	{"slack", "Slack", "work", "slack.com slack-edge.com slackb.com slack-msgs.com"},
	{"office", "Microsoft 365", "work", "office.com office365.com office.net microsoft365.com outlook.com live.com sharepoint.com onedrive.com microsoftonline.com 1drv.com svc.ms cloud.microsoft"},
	{"gdrive", "Google Drive / Docs", "work", "drive.google.com docs.google.com drive.googleapis.com sheets.google.com"},
	{"gmail", "Gmail", "work", "mail.google.com gmail.com inbox.google.com"},
	{"gphotos", "Google Fotos", "work", "photos.google.com photosdata-pa.googleapis.com"},
	{"icloud", "iCloud", "work", "icloud.com icloud-content.com apple-cloudkit.com cdn-apple.com.akadns.net me.com"},
	{"dropbox", "Dropbox", "work", "dropbox.com dropboxusercontent.com dropboxapi.com dropboxstatic.com"},
	{"notion", "Notion", "work", "notion.so notion.site notion.com"},
	{"proton", "Proton", "work", "proton.me protonmail.com protonmail.ch"},
	{"gmx", "GMX / WEB.DE", "work", "gmx.net gmx.de web.de ui-portal.de mail.com"},
	{"teamviewer", "TeamViewer", "work", "teamviewer.com"},
	{"anydesk", "AnyDesk", "work", "anydesk.com"},
	{"claude", "Claude", "ai", "claude.ai anthropic.com claude.com claudeusercontent.com"},
	{"chatgpt", "ChatGPT / OpenAI", "ai", "openai.com chatgpt.com oaistatic.com oaiusercontent.com sora.com"},
	{"gemini", "Gemini", "ai", "gemini.google.com generativelanguage.googleapis.com aistudio.google.com"},
	{"copilot", "Copilot", "ai", "copilot.microsoft.com githubcopilot.com copilot.cloud.microsoft"},
	{"perplexity", "Perplexity", "ai", "perplexity.ai pplx.ai"},
	{"mistral", "Mistral", "ai", "mistral.ai"},
	{"deepseek", "DeepSeek", "ai", "deepseek.com"},
	{"huggingface", "Hugging Face", "ai", "huggingface.co hf.co"},
	{"steam", "Steam", "game", "steampowered.com steamcommunity.com steamcontent.com steamstatic.com steamusercontent.com steamserver.net steam-chat.com"},
	{"epic", "Epic Games / Fortnite", "game", "epicgames.com epicgames.dev fortnite.com unrealengine.com ol.epicgames.com"},
	{"playstation", "PlayStation", "game", "playstation.com playstation.net sonyentertainmentnetwork.com"},
	{"xbox", "Xbox", "game", "xbox.com xboxlive.com xboxservices.com xboxab.com"},
	{"nintendo", "Nintendo", "game", "nintendo.net nintendo.com nintendo.de"},
	{"roblox", "Roblox", "game", "roblox.com rbxcdn.com rbx.com"},
	{"minecraft", "Minecraft", "game", "minecraft.net mojang.com minecraftservices.com"},
	{"riot", "Riot Games", "game", "riotgames.com leagueoflegends.com pvp.net riotcdn.net playvalorant.com"},
	{"blizzard", "Battle.net", "game", "battle.net blizzard.com blzstatic.cn"},
	{"ea", "EA", "game", "ea.com origin.com eaassets-a.akamaihd.net"},
	{"ubisoft", "Ubisoft", "game", "ubisoft.com ubi.com"},
	{"supercell", "Supercell", "game", "supercell.com supercell.net clashofclans.com clashroyaleapp.com brawlstarsgame.com"},
	{"geforcenow", "GeForce NOW", "game", "geforcenow.com nvidiagrid.net"},
	{"github", "GitHub", "dev", "github.com githubusercontent.com githubassets.com github.io ghcr.io"},
	{"gitlab", "GitLab", "dev", "gitlab.com gitlab-static.net"},
	{"docker", "Docker", "dev", "docker.com docker.io"},
	{"npm", "npm", "dev", "npmjs.org npmjs.com"},
	{"pypi", "PyPI", "dev", "pypi.org pythonhosted.org"},
	{"stackoverflow", "Stack Overflow", "dev", "stackoverflow.com stackexchange.com sstatic.net"},
	{"jetbrains", "JetBrains", "dev", "jetbrains.com"},
	{"vscode", "VS Code", "dev", "visualstudio.com vscode.dev vsassets.io vscode-cdn.net"},
	{"amazon", "Amazon", "shop", "amazon.com amazon.de amazon.co.uk amazon.fr amazon.it amazon.es media-amazon.com ssl-images-amazon.com images-amazon.com"},
	{"ebay", "eBay", "shop", "ebay.com ebay.de ebaystatic.com ebayimg.com kleinanzeigen.de"},
	{"aliexpress", "AliExpress / Alibaba", "shop", "aliexpress.com alicdn.com alibaba.com aliexpress-media.com"},
	{"temu", "Temu", "shop", "temu.com kwcdn.com"},
	{"shein", "SHEIN", "shop", "shein.com ltwebstatic.com"},
	{"zalando", "Zalando", "shop", "zalando.de zalando.com ztat.net"},
	{"paypal", "PayPal", "shop", "paypal.com paypalobjects.com"},
	{"klarna", "Klarna", "shop", "klarna.com klarnacdn.net"},
	{"wikipedia", "Wikipedia", "news", "wikipedia.org wikimedia.org wiktionary.org"},
	{"spiegel", "Spiegel", "news", "spiegel.de"},
	{"heise", "heise", "news", "heise.de heise.cloud"},
	{"duolingo", "Duolingo", "news", "duolingo.com"},
	{"apple", "Apple", "update", "apple.com mzstatic.com apple-dns.net aaplimg.com apple.news cdn-apple.com itunes.com"},
	{"appstore", "App Store", "update", "apps.apple.com itunes.apple.com iosapps.itunes.apple.com osxapps.itunes.apple.com"},
	{"appleupdate", "Apple-Updates", "update", "swcdn.apple.com updates.cdn-apple.com updates-http.cdn-apple.com mesu.apple.com gdmf.apple.com"},
	{"playstore", "Google Play", "update", "play.google.com play.googleapis.com play-fe.googleapis.com gvt1.com gvt2.com android.clients.google.com"},
	{"windowsupdate", "Windows Update", "update", "windowsupdate.com update.microsoft.com delivery.mp.microsoft.com do.dsp.mp.microsoft.com"},
	{"microsoft", "Microsoft", "update", "microsoft.com windows.com windows.net msftconnecttest.com msftncsi.com azureedge.net s-microsoft.com msedge.net"},
	{"debian", "Linux-Pakete", "update", "debian.org ubuntu.com launchpad.net archlinux.org fedoraproject.org alpinelinux.org"},
	{"samsung", "Samsung", "update", "samsung.com samsungcloud.com samsungapps.com samsungdm.com samsungqbe.com samsungcloudsolution.com"},
	{"xiaomi", "Xiaomi", "update", "xiaomi.com miui.com mi.com xiaomi.net"},
	{"huawei", "Huawei", "update", "huawei.com hicloud.com dbankcloud.com"},
	{"mozilla", "Mozilla / Firefox", "update", "mozilla.org mozilla.com firefox.com mozilla.net"},
	{"google", "Google", "web", "google.com google.de googleapis.com gstatic.com googleusercontent.com ggpht.com withgoogle.com google"},
	{"gmaps", "Google Maps", "web", "maps.google.com maps.googleapis.com maps.gstatic.com"},
	{"bing", "Bing", "web", "bing.com bing.net"},
	{"duckduckgo", "DuckDuckGo", "web", "duckduckgo.com"},
	{"baidu", "Baidu", "web", "baidu.com bdstatic.com bcebos.com"},
	{"yandex", "Yandex", "web", "yandex.ru yandex.net yastatic.net yandex.com"},
	{"yahoo", "Yahoo", "web", "yahoo.com yimg.com"},
	{"gads", "Google-Werbung", "ads", "doubleclick.net googlesyndication.com googleadservices.com google-analytics.com googletagmanager.com googletagservices.com admob.com app-measurement.com adservice.google.com 2mdn.net"},
	{"ads", "Werbung & Tracker", "ads", "adnxs.com criteo.com criteo.net taboola.com outbrain.com pubmatic.com rubiconproject.com amazon-adsystem.com scorecardresearch.com adjust.com appsflyer.com appsflyersdk.com branch.io applovin.com unity3d.com unityads.unity3d.com hotjar.com adsrvr.org casalemedia.com openx.net smartadserver.com teads.tv moatads.com quantserve.com ioam.de adform.net mopub.com vungle.com chartboost.com segment.io mixpanel.com amplitude.com clarity.ms"},
	{"crash", "Absturzberichte", "ads", "crashlytics.com sentry.io bugsnag.com newrelic.com nr-data.net datadoghq.com"},
	{"cloudflare", "Cloudflare", "cdn", "cloudflare.com cloudflare.net cloudflareinsights.com cdnjs.com cloudflareclient.com workers.dev pages.dev r2.dev cloudflarestorage.com"},
	{"akamai", "Akamai", "cdn", "akamai.net akamaized.net akamaihd.net akamaiedge.net edgekey.net edgesuite.net akadns.net akstat.io"},
	{"fastly", "Fastly", "cdn", "fastly.net fastlylb.net fastly-edge.com"},
	{"aws", "Amazon AWS", "cdn", "amazonaws.com cloudfront.net awsstatic.com aws.amazon.com awsglobalaccelerator.com"},
	{"jsdelivr", "jsDelivr", "cdn", "jsdelivr.net unpkg.com"},
	{"bunny", "bunny.net", "cdn", "b-cdn.net bunnycdn.com"},
	{"azure", "Microsoft Azure", "cdn", "azure.com azurewebsites.net azurefd.net trafficmanager.net"},
	{"tailscale", "Tailscale", "vpn", "tailscale.com tailscale.io ts.net"},
	{"nordvpn", "NordVPN", "vpn", "nordvpn.com nordcdn.com"},
	{"mullvad", "Mullvad", "vpn", "mullvad.net"},
	{"privaterelay", "iCloud Privat-Relay", "vpn", "mask.icloud.com mask-h2.icloud.com mask-api.icloud.com"},
	{"doh", "Verschlüsseltes DNS", "net", "dns.google cloudflare-dns.com one.one.one.one dns.quad9.net dns.nextdns.io dns.adguard-dns.com doh.opendns.com mozilla.cloudflare-dns.com"},
}

// Anwendungen, die sich am Protokoll zeigen (Kennung = Protokoll)
var protoApps = []App{
	{"bittorrent", "BitTorrent", "p2p"}, {"ssh", "SSH", "net"}, {"dns", "DNS", "net"}, {"stun", "Anrufe & P2P (STUN)", "chat"},
	{"wireguard", "WireGuard", "vpn"}, {"openvpn", "OpenVPN", "vpn"}, {"ipsec", "IPsec / IKEv2", "vpn"}, {"ntp", "Zeitabgleich (NTP)", "net"},
	{"mail", "E-Mail (IMAP/SMTP)", "work"}, {"smb", "Windows-Freigaben (SMB)", "net"}, {"rdp", "Remotedesktop (RDP)", "work"},
	{"ftp", "FTP", "net"}, {"mqtt", "MQTT (Smart Home)", "net"}, {"push", "Push-Nachrichten", "update"},
	{"intern", "Zwischen VPN-Geräten", "net"}, {"web", "Sonstige Webseiten", "web"}, {"", "Nicht erkannt", "other"},
}

var (
	appByID  = map[string]App{}
	byDomain = map[string]string{}
	appNets  = map[string][]netip.Prefix{}
)

func init() {
	for _, a := range protoApps {
		appByID[a.ID] = a
	}
	for _, d := range defs {
		appByID[d.id] = App{d.id, d.name, d.cat}
		for _, h := range strings.Fields(d.domains) {
			byDomain[h] = d.id
		}
	}
	// Telegram verbindet sich ohne Servernamen direkt mit seinen Adressen
	for _, n := range []string{"149.154.160.0/20", "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.20.0/22",
		"91.108.56.0/22", "95.161.64.0/20", "2001:b28:f23d::/48", "2001:b28:f23f::/48", "2001:67c:4e8::/48"} {
		appNets["telegram"] = append(appNets["telegram"], netip.MustParsePrefix(n))
	}
}

// AppInfo: Name und Kategorie einer Kennung.
func AppInfo(id string) App {
	if a, ok := appByID[id]; ok {
		return a
	}
	return App{id, id, "other"}
}

// Apps: alle bekannten Anwendungen.
func Apps() map[string]App { return appByID }

// AppOfHost: Anwendung zu einem Servernamen ("" = unbekannt).
func AppOfHost(h string) string {
	for h != "" {
		if id, ok := byDomain[h]; ok {
			return id
		}
		_, rest, ok := strings.Cut(h, ".")
		if !ok {
			return ""
		}
		h = rest
	}
	return ""
}

var portProto = map[uint16]string{22: "ssh", 53: "dns", 853: "dns", 123: "ntp", 3478: "stun", 19302: "stun", 51820: "wireguard", 1194: "openvpn",
	500: "ipsec", 4500: "ipsec", 25: "mail", 465: "mail", 587: "mail", 993: "mail", 995: "mail", 143: "mail", 110: "mail", 445: "smb", 3389: "rdp",
	21: "ftp", 1883: "mqtt", 8883: "mqtt", 5223: "push", 5228: "push", 5229: "push", 5230: "push", 80: "http"}

// Classify ordnet eine Verbindung ein: Anwendung und Protokoll. host und hit dürfen leer sein.
func Classify(k Key, host, hit string) (app, proto string) {
	proto = hit
	if proto == "" {
		switch p := portProto[k.Dst.Port()]; {
		case p != "":
			proto = p
		case k.Dst.Port() == 443 && k.Proto == UDP:
			proto = "quic"
		case k.Dst.Port() == 443:
			proto = "tls"
		case k.Proto == UDP:
			proto = "udp"
		default:
			proto = "tcp"
		}
	}
	if app = AppOfHost(host); app != "" {
		return app, proto
	}
	for id, nets := range appNets {
		for _, n := range nets {
			if n.Contains(k.Dst.Addr()) {
				return id, proto
			}
		}
	}
	switch proto {
	case "tls", "quic", "http":
		if host == "" {
			return "", proto
		}
		return "web", proto
	case "tcp", "udp":
		return "", proto
	}
	return proto, proto
}

var noisy = regexp.MustCompile(`\d.*\d|--`)

// Site verkürzt einen Servernamen für die Statistik: Hauptdomain und höchstens eine sprechende Ebene
// davor („rr3---sn-4g5e.googlevideo.com“ → „googlevideo.com“, „mail.google.com“ bleibt).
func Site(h string) string {
	base, err := publicsuffix.EffectiveTLDPlusOne(h)
	if err != nil || h == base {
		return h
	}
	sub := strings.TrimSuffix(h, "."+base)
	if i := strings.LastIndexByte(sub, '.'); i >= 0 {
		sub = sub[i+1:]
	}
	if sub == "www" || len(sub) > 24 || noisy.MatchString(sub) {
		return base
	}
	return sub + "." + base
}

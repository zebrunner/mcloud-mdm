# Zebrunner MCloud MDM

The MDM service of [MCloud](https://github.com/zebrunner/mcloud) next to [NanoHUB](https://github.com/micromdm/nanohub) (the Apple MDM server, its API and the webhook): the device identities by SCEP with a one-time challenge per enrollment profile, the enrollment profiles of the agents of the device hosts, and the admin UI of the MDM commands, the ready profiles and the DDM declarations. One Go program, the image is `linux/amd64` and `linux/arm64` on Alpine.

```text
 iPhone ---- https /mdm, /checkin -----------> proxy of MCloud --> NanoHUB (MySQL) --> APNs
   |   \---- https /scep (one-time challenge) -> proxy of MCloud --> mcloud-mdm :8080
   | USB                                                                 |  ^ webhook
 agent of the device host -- GET /mdm/enroll (token) --> proxy ------->  |  |
                                                     admin UI :8081 <----+--+ (MCloud authentication)
```

- The device listener (`:8080`) is published by the proxy of MCloud: `/scep`, `/mdm/enroll` and `/healthz`.
- The admin listener (`:8081`) takes only the requests with `MDM_ADMIN_TOKEN` (`Authorization: Bearer <token>`, or the token as the password of Basic: a browser asks for it) and is never published without the authentication of MCloud: it sends any MDM command to any device. NanoHUB posts its webhook there, with the token in the userinfo of its webhook URL.
- An enrollment needs the device on USB once (supervision, then the profile installed with no prompt by the agent: go-ios and the supervision identity); every command afterwards goes over the network and APNs. Apple Business (ADE) is the other way in: the enrollment profile URL is the same.
- Android: [Headwind MDM](https://github.com/h-mdm/hmdm-server) is the server and the agent of `android/agent` the device owner, set over adb with no factory reset; mcloud-mdm drives Headwind MDM by its API ([Android](#android)).

## Image contents

| Component | Version |
| --- | --- |
| Go | 1.27.4 (build stage), the module needs 1.26 |
| [smallstep/scep](https://github.com/smallstep/scep) | the SCEP protocol (RFC 8894) |
| [howett.net/plist](https://github.com/DHowett/go-plist) | 1.0.1, the profiles and the commands |
| Alpine | 3.24.3 |

## Build

```bash
make build VERSION=<version>   # public.ecr.aws/zebrunner/mcloud-mdm:<version> in the local docker
make push VERSION=<version>    # built by docker buildx and pushed: docker login public.ecr.aws first
make binary                    # bin/mcloud-mdm for this machine, without docker
```

`make build` builds the image for the platform of this machine, `make push` builds `linux/amd64` and `linux/arm64` (`PLATFORMS`) with `docker buildx` and pushes them as one multi-platform image. `IMAGE_REPO` sets another repository, `VERSION` is the tag, the `org.opencontainers.image.version` label and the version of the program (`dev` by default, required by `push`). `make push` uses the buildx builder `mcloud` (docker-container driver), which it creates once. The Go image of the build stage builds the program for the target platform, so no platform is emulated.

The version is the tag of git of a release, no file keeps it (CONVENTIONS.md#versions). The images are `public.ecr.aws/zebrunner/mcloud-mdm`: CI publishes every merge into `develop` as `develop-latest` (the newest one, the only image of `develop` kept; its label `org.opencontainers.image.version` is `develop-<sha>`). A release is `make release VERSION=<version>` ([the releases](https://github.com/zebrunner/mcloud-conventions/blob/main/README.md#the-releases) of mcloud-conventions): it opens the pull request of `develop` into `main`, a maintainer merges it after its CI and tags the merge commit `<version>`; CI of the tag publishes `<version>` and creates the GitHub release.

## Run

NanoHUB trusts the SCEP CA of mcloud-mdm (`-ca`) and posts its webhook to the admin listener. It gets the certificate of the CA only, never the data volume (`scep/ca.key`, `state.json` with the unlock tokens of the devices): a one-shot service copies `scep/ca.pem` into a volume of its own at every start (MCloud: `mcloud-mdm-ca`):

```yaml
services:
  mdm:
    image: public.ecr.aws/zebrunner/mcloud-mdm:develop-latest
    environment:
      MDM_PUBLIC_URL: https://mcloud.example.com
      NANOHUB_URL: http://mdm-nanohub:9004
      NANOHUB_API_KEY: ${NANOHUB_API_KEY}
      MDM_ENROLL_TOKEN: ${MDM_ENROLL_TOKEN}
      MDM_ADMIN_TOKEN: ${MDM_ADMIN_TOKEN}
      # the node of each device (MDM_ENFORCE_NODE_BINDING, on by default)
      MDM_STF_URL: http://stf-api:3000
      MDM_STF_TOKEN: ${MDM_STF_TOKEN}
    volumes:
      - mdm-data:/data
  mdm-ca:
    image: alpine:3.24
    entrypoint: ["/bin/sh", "-c", "cp /mdm-data/scep/ca.pem /ca/ca.pem.new && chmod 644 /ca/ca.pem.new && mv -f /ca/ca.pem.new /ca/ca.pem"]
    network_mode: none
    volumes:
      - mdm-data:/mdm-data:ro
      - mdm-ca:/ca
    depends_on:
      mdm:
        condition: service_healthy
    restart: "no"
  mdm-nanohub:
    image: ghcr.io/micromdm/nanohub:0.2.0
    environment:
      NANOHUB_API_KEY: ${NANOHUB_API_KEY}
      NANOHUB_CA: /mdm-ca/ca.pem
      NANOHUB_STORAGE: mysql
      NANOHUB_STORAGE_DSN: nanohub:${MYSQL_PASSWORD}@tcp(mdm-mysql:3306)/nanohub?parseTime=true
      NANOHUB_WEBHOOK_URL: http://admin:${MDM_ADMIN_TOKEN}@mdm:8081/webhook
    volumes:
      - mdm-ca:/mdm-ca:ro
    depends_on:
      mdm-ca:
        condition: service_completed_successfully
volumes:
  mdm-data:
  mdm-ca:
```

The proxy publishes `/mdm` and `/checkin` of NanoHUB and `/scep`, `/mdm/enroll` of mcloud-mdm on the address of `MDM_PUBLIC_URL`; the admin UI behind the authentication of MCloud. The SCEP CA is created at the first start (`/data/scep/ca.pem`, `ca.key`); start NanoHUB after it (`mdm-ca` above).

Then, in the admin UI: upload the APNs push certificate and its key (the tab Push certificate), and the agents can enroll the devices.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `MDM_PUBLIC_URL` | | the https URL the devices and the agents reach: the MDM server is `<MDM_PUBLIC_URL>/mdm`, the enrollment profile `<MDM_PUBLIC_URL>/mdm/enroll`; required |
| `MDM_SCEP_URL` | `<MDM_PUBLIC_URL>/scep` | the SCEP URL of the enrollment profile, e.g. plain http of a lab with a self-signed certificate |
| `MDM_DEVICE_LISTEN` | `:8080` | the device listener: `/scep`, `/mdm/enroll`, `/healthz`, the gateway of the Android agents (`<path of HMDM_PUBLIC_URL>/rest/...`, `/files/...`, [Per-device secrets](#per-device-secrets)) |
| `MDM_ADMIN_LISTEN` | `:8081` | the admin UI, its API (`/api/...`) and the webhook of NanoHUB (`/webhook`) |
| `MDM_DATA_DIR` | `/data` | the SCEP CA (`scep/`), the registry of the device identities (`identities.json`, mode 600, [Device identities](#device-identities)) and the state of the UI (`state.json`, mode 600: it has the unlock tokens of the devices) |
| `NANOHUB_URL` | `http://mdm-nanohub:9004` | the API of NanoHUB |
| `NANOHUB_API_KEY` | | the API key of NanoHUB; required |
| `MDM_ENROLL_TOKEN` | | the secret of 16+ characters of `GET /mdm/enroll` (`Authorization: Bearer`); required |
| `MDM_ADMIN_TOKEN` | | the secret of 32+ characters of every request of the admin listener (`Authorization: Bearer <token>`, or the password of Basic with any user); `401` with a Basic challenge without it; required |
| `MDM_PROFILE_ID` | `com.zebrunner.mcloud.mdm` | the PayloadIdentifier of the enrollment profile |
| `MDM_ORG_NAME` | `Zebrunner MCloud` | the organization of the profiles and of the SCEP CA |
| `MDM_TLS_CA_FILE` | | the PEM CA of a self-signed MDM server: the enrollment profile installs it and pins the MDM connection to it |
| `MDM_CHALLENGE_TTL` | `10m` | the life of the one-time SCEP challenge of an enrollment profile |
| `MDM_CERT_DAYS` | `365` | the validity of the device identities, 1-3650 days; a device renews its identity (RenewalReq signed by it) when the registry knows it and it is not revoked |
| `LOGGER_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARN` or `ERROR` |
| `HMDM_URL` | | the API of Headwind MDM, e.g. `http://mdm-hmdm:8080`; empty: no Android |
| `HMDM_LOGIN` | `admin` | the user of Headwind MDM |
| `HMDM_PASSWORD` | | its password (`android/hmdm-init.sh` sets it); required with `HMDM_URL` |
| `HMDM_PUBLIC_URL` | `<MDM_PUBLIC_URL>/hmdm` | the URL of Headwind MDM the agents reach (one path segment at most: the agent sends it as its server project), https (plain http: a lab only, logged) |
| `HMDM_SHARED_SECRET` | | the `SHARED_SECRET` of Headwind MDM, 16+ characters without colons or spaces; required with `HMDM_URL`. mcloud-mdm signs the requests of the agents with their own secret to Headwind MDM with it; the agents before `6.40.2-mcloud` (and the ones not set up again since) have it themselves (their request signatures, their MQTT password, their token) while `MDM_ANDROID_SHARED_SECRET_ALLOWED` is `true` |
| `HMDM_MQTT_PORT` | `31443` for an https `HMDM_PUBLIC_URL`, `31000` otherwise | the MQTT port of the agents on the host of `HMDM_PUBLIC_URL` (TLS when it is https) |
| `HMDM_TLS_CA_FILE` | | the PEM CA of a private certificate of `HMDM_PUBLIC_URL`: the setup installs it on the devices (a lab) |
| `HMDM_TLS_PIN` | | the TLS pins of `HMDM_PUBLIC_URL` for the agents (`pin` of the setup: the base64 of the SHA-256 of the public key of the certificate, as `MCLOUD_TLS_PIN` of mcloud-agent; up to 4, comma separated, e.g. the old and the new key of a rotation); every setup sends them, an agent with pins accepts that key only; empty: none (the CAs of the device) |
| `MDM_ANDROID_AGENT_APK` | `/android/mcloud-mdm-agent.apk` | the agent (`make agent`) served at `/android/agent.apk` |
| `MDM_ANDROID_DEVICE_KEY` | | the key of the secrets of the Android agents: the secret of a device is `HMAC-SHA256(key, <context> + serial)`, an agent `6.40.2-mcloud`+ gets it at its setup instead of `HMDM_SHARED_SECRET` ([Per-device secrets](#per-device-secrets)); 32+ characters without spaces (`openssl rand -hex 32`); required with `HMDM_URL` while `MDM_ANDROID_SHARED_SECRET_ALLOWED` is `false` (the default); empty: every agent keeps the shared secret (`MDM_ANDROID_SHARED_SECRET_ALLOWED=true` only, logged). Keep it with `mdm.env`: without it no agent with its own secret is set up or released again (a factory reset) |
| `MDM_ANDROID_DEVICE_KEY_PREVIOUS` | | the key before a rotation of `MDM_ANDROID_DEVICE_KEY`: the secrets it derived are still accepted (`auth=device-previous` in the status) and are a token of the next setup, which moves the agent to the new key; empty once every agent is set up again |
| `MDM_ANDROID_SHARED_SECRET_ALLOWED` | `false` | `false`: every agent has its own secret: no setup or release carries `HMDM_SHARED_SECRET`, the gateway and the MQTT proxy refuse it (an agent before `6.40.2-mcloud` is cut off); needs `MDM_ANDROID_DEVICE_KEY` with `HMDM_URL`. `true` (an earlier farm, [Upgrade from the earlier defaults](#upgrade-from-the-earlier-defaults)): the agents not yet set up with the secret of their device keep the shared secret, logged at the start; `false` once none is left (`mcloud-mdm -android-agents`, the doctor of MCloud). With `true` the shared secret goes only into the setup and the release of a device whose agent never used its own secret |
| `MDM_ANDROID_MQTT_LISTEN` | `:1883` | the MQTT proxy of the agents (plain MQTT: the TLS of the proxy of MCloud in front of it, `HMDM_MQTT_PORT`) |
| `HMDM_MQTT_BROKER` | `<host of HMDM_URL>:31000` | the MQTT broker of Headwind MDM (`mqtt.server.uri`) the MQTT proxy connects the agents to; never published |
| `MDM_ANDROID_FRP_ACCOUNTS` | | the Google accounts of the farm that unlock a device reset in its recovery mode with the preset `frp-accounts` and an empty parameter: their user IDs (digits, People API `people/<ID>`), up to 10, comma separated, e.g. `100000000000000000001,100000000000000000002`; empty: the preset needs its accounts in the admin UI ([Factory reset protection](#factory-reset-protection)) |
| `MDM_ANDROID_LEGACY_SETUP` | `false` | `false`: the staged form only (the secret on the stdin of `content write`, in no command line of the device), a node or an agent without it is refused (`409`). `true`, an opt-in for Android 8 (no `content write`) and the agents without the staged form: the nodes also get the setup and the release command of the agent with its secret (the one of the device, and `HMDM_SHARED_SECRET` while allowed) in their arguments, which every process of the shell uid of the device reads in `/proc` (the remote debug of the users too): whoever reads it may set the agent up or release it. Logged at the start, see [Android](#android) |
| `MDM_STF_URL` | | the API of STF (MCloud, `http://stf-api:3000`): the names, nodes and locations of the devices (the groups of the admin UI), whether a user has a device (the jobs on free devices only); empty: none of them |
| `MDM_STF_TOKEN` | | an access token of STF (Settings, Keys) for `MDM_STF_URL`, read only; of an admin of STF: the device identities of the revoked nodes are revoked too (`GET /api/v1/nodes`, [Device identities](#device-identities)) |
| `MDM_ENFORCE_NODE_BINDING` | `true` | `true`: a node acts on the MDM of its own devices only ([Node binding](#node-binding)); needs `MDM_STF_URL` and `MDM_STF_TOKEN`. `false`: every node may enroll, rename and release every device of the farm and gets the secrets of every Android agent (logged at the start) |

### Upgrade from the earlier defaults

The defaults are the safe ones: `MDM_ENFORCE_NODE_BINDING=true`, `MDM_ANDROID_SHARED_SECRET_ALLOWED=false` (with `MDM_ANDROID_DEVICE_KEY` required for Android) and `MDM_ANDROID_LEGACY_SETUP=false`. Before, they were `false`, `true` and `true`: a node could act on every device and take the secrets of every Android agent, and the shared secret of every agent went into the command line of the devices. A deployment of the earlier defaults sets the earlier values explicitly to keep its behavior (MCloud does it for an MDM that ran before, its doctor warns while they are on), then moves to the defaults:

1. `MDM_ENFORCE_NODE_BINDING=true` with `MDM_STF_URL` and `MDM_STF_TOKEN` once STF and the proxy pass `X-MCloud-Node` ([Node binding](#node-binding)).
2. `MDM_ANDROID_DEVICE_KEY` and the agents set up again with the secret of their device ([Per-device secrets](#per-device-secrets)), then `MDM_ANDROID_SHARED_SECRET_ALLOWED=false`.
3. `MDM_ANDROID_LEGACY_SETUP=false` once every node has the staged form (mcloud-agent, `android/enroll.sh`) and no Android 8 device is left (or it is enrolled with the opt-in only when needed).

Without the explicit values mcloud-mdm does not start until the configuration of the defaults is complete (`MDM_STF_URL` for the binding, `MDM_ANDROID_DEVICE_KEY` for Android), the error names the variable.

## Enrollment

`GET /mdm/enroll?udid=<udid>` with `Authorization: Bearer <MDM_ENROLL_TOKEN>` returns an enrollment profile (`application/x-apple-aspen-config`) with a new one-time SCEP challenge: it signs one device identity within `MDM_CHALLENGE_TTL`, a leaked profile is useless afterwards. The agent of the device host installs it over USB with no prompt on a supervised device:

```bash
curl -fsS -H "Authorization: Bearer $MDM_ENROLL_TOKEN" "https://mcloud.example.com/mdm/enroll?udid=$UDID" -o enroll.mobileconfig
P12_PASSWORD=... ios profile add enroll.mobileconfig --p12file=supervision.p12 --udid=$UDID
```

- The user can always remove the MDM profile: iOS refuses an MDM payload in a profile that cannot be removed unless it comes from ADE (checked on iOS 18.7.11). The removal is the `CheckOut` event; the agent enrolls the device again.
- The removal of the MDM profile removes every profile MDM installed; the DDM declarations come back with the next enrollment (mcloud-mdm notifies DDM after it).
- Developer Mode, the supervision and the recovery of a device that lost MDM need USB: no MDM command or key exists for them.

### Device identities

The SCEP CA signs the identity of a device (the key of the device, its certificate is the identity of every MDM request) for the one-time challenge of an enrollment profile, or for a renewal signed by the identity itself:

- The server sets the subject: `CN=mcloud-mdm-<udid>-<8 hex digits>` of the profile of `/mdm/enroll?udid=<udid>` (`mcloud-mdm-<8 hex digits>` without a udid, allowed without `MDM_ENFORCE_NODE_BINDING` only), the organization of the CA; the subject of the CSR is never used. A renewal keeps the subject of the identity it renews.
- The registry (`identities.json` of `MDM_DATA_DIR`, mode 600) keeps every identity signed since its start: serial, subject, udid, the node that asked for the profile (`X-MCloud-Node` of the proxy), origin (`enrollment`, `renewal`, `adopted`), the identity a renewal replaces, the revocation and its reason. Expired identities go after 30 days.
- A renewal is signed only for an identity of the registry that is not revoked (and still valid for the CA); a renewal replaces the identities renewed from the same identity before (one lineage per device). An identity the registry does not know is refused, but for the identities signed before the registry (the devices enrolled before this version): adopted at their first renewal when the certificate verifies, was signed before the start of the registry, its subject names a udid (`mcloud-mdm-<udid>-...`), that device is enrolled now (the webhook of NanoHUB) and it has no identity of the registry yet. Anything else (e.g. a profile without a udid) enrolls again before the identity expires (`./zebrunner.sh mdm enroll` of mcloud-agent).
- Revoked: the identities of a device when a new one is signed for its new enrollment profile (`replaced by a new enrollment`) and when a node releases it (`POST /mdm/release`, `released`); the identities of the profiles of a node STF revoked (until its revocation, their renewals too) or deleted (STF deletes revoked nodes only), read from STF every 5 minutes with an `MDM_STF_TOKEN` of an admin (another token: logged, nothing revoked; an empty list of STF revokes nothing); by an admin, `POST /api/identities/revoke` of the admin listener with `{"serial": "<hex>"}`, `{"udid": "<udid>"}` or `{"node": "<label>"}`. `GET /api/identities` lists them.
- NanoHUB checks the identity of every request against the CA only (`-ca`, no revocation list): a revoked identity keeps working there until it expires or the device enrolls again (the new profile replaces it on the device); the registry stops its renewal and no identity is signed without a fresh challenge. NanoMDM binds the certificate of an enrollment to it at `Authenticate` and does not compare the udid with the subject of the identity, so a node that could get a challenge (any node without `MDM_ENFORCE_NODE_BINDING`, its own devices with it) still holds an identity of the CA until it expires: keep `MDM_CERT_DAYS` as short as the farm can re-enroll, and a leaked CA key means a new CA (every device enrolls again).

## Android

Headwind MDM (`headwindmdm/hmdm`, amd64 only, with PostgreSQL) is the server of the Android agents: their configurations, the MQTT push and the device info. It serves plain http and MQTT inside; the proxy terminates TLS (`proxy.conf`): https under `/hmdm` of the domain of the farm (`HMDM_PUBLIC_URL`) to the gateway of mcloud-mdm, which strips the prefix, and MQTT over TLS on the same host (`HMDM_MQTT_PORT`, 31443 -> the MQTT proxy of mcloud-mdm, 1883 -> the broker of Headwind MDM, 31000), see [Per-device secrets](#per-device-secrets). No DNS name or certificate of its own.

- `android/hmdm-entrypoint.sh` (the entrypoint of `hmdm`) writes the context of the web application at every start: `base.url` is `HMDM_PUBLIC_URL`, `secure.enrollment=1` (the agents sign their requests with `SHARED_SECRET`: nobody else enrolls or reads a configuration, checked: an unsigned request is refused), `mqtt.auth=1` and `mqtt.admin.password` = `HMDM_MQTT_ADMIN_PASSWORD` (required, 16+ letters and digits; it stops otherwise).
- It checks the downloads of the entrypoint of the image, which has no checksum: the web application (`HMDM_URL`, into `work/cache`) and the APKs of the applications of its first start (the `init.sql` of `CLIENT_VERSION` and `HMDM_VARIANT`, from `https://h-mdm.com/files`, into `work/files`: the agent, pager, phoneproxy, LauncherRestarter). It fetches them first and keeps them only with their SHA-256 of `/hmdm.sha256` (`HMDM_SHA256_FILE`, `sha256sum` lines by file name; `android/hmdm.sha256` has the ones of `hmdm-5.41.1-os.war` and `CLIENT_VERSION` 6.40), so the image finds them and fetches nothing. A missing sum or another content stops the start with the reason (fails closed); a cached file of another content is fetched again and a `webapps/ROOT.war` of another content is removed (the image copies the checked one). The update of the web panel ("Check for updates") is not applied: the web application is the one of `HMDM_URL`, a new one is a new `HMDM_URL` with its sum. `FORCE_RECONFIGURE=true` is refused (the image would fetch again without the check and write its own context). A new version: its file from `https://h-mdm.com/files/`, `sha256sum` of it into the sums.
- The MQTT broker of Headwind MDM (ActiveMQ inside `hmdm`, `mqtt.auth=1`) has two users: `hmdm`, the agents, with the password `SHA1("hmdm" + SHARED_SECRET)`: they read their pushes, publish nothing; `admin`, Headwind MDM itself (it publishes the pushes, the commands), with `mqtt.admin.password`. Without that parameter Headwind MDM uses a default admin password built into it, the same in every installation: whoever reaches the broker (31443 from the site) could publish commands to every agent. Nothing else uses the admin: mcloud-mdm sends the pushes through the API of Headwind MDM. The check: an MQTT `CONNECT` of `admin` with the default password is refused (`CONNACK` "not authorized"), e.g. `mosquitto_pub -h <farm> -p 31443 --capath /etc/ssl/certs -u admin -P <the default password> -t x -m x` from the site, or `-h mcloud-mdm-hmdm -p 31000` inside its docker network.
- `android/hmdm-init.sh` (a one-shot service on the `postgres` image) sets `HMDM_PASSWORD` (Headwind MDM asks for a new password at its first start) and points the URLs of the files of the applications to `HMDM_PUBLIC_URL`; with `HMDM_INTERNAL_URL` it waits for the web application first (the init.sql of the first start would bring the reset back) and applies it again for a minute.
- The web panel and the API of the admins are never published: mcloud-mdm reaches them inside, the panel is for `ssh -L` only. Tomcat logs "Error creating SSLContext" of its unused 8443 connector: harmless.

```yaml
  hmdm:
    image: headwindmdm/hmdm:0.1.9
    entrypoint: ["/bin/sh", "/hmdm-entrypoint.sh"]
    environment:
      SQL_HOST: hmdm-postgres
      SQL_USER: hmdm
      SQL_BASE: hmdm
      SQL_PASS: ${HMDM_SQL_PASS}
      PROTOCOL: http
      BASE_DOMAIN: farm.example.com
      HMDM_PUBLIC_URL: https://farm.example.com/hmdm
      SHARED_SECRET: ${HMDM_SHARED_SECRET}
      HMDM_MQTT_ADMIN_PASSWORD: ${HMDM_MQTT_ADMIN_PASSWORD}
      HMDM_URL: https://h-mdm.com/files/hmdm-5.41.1-os.war
      CLIENT_VERSION: "6.40"
    volumes:
      - ./android/hmdm-entrypoint.sh:/hmdm-entrypoint.sh:ro
      - ./android/hmdm.sha256:/hmdm.sha256:ro
  hmdm-init:
    image: postgres:16-alpine
    entrypoint: ["/bin/sh", "/hmdm-init.sh"]
    environment:
      PGHOST: hmdm-postgres
      PGUSER: hmdm
      PGPASSWORD: ${HMDM_SQL_PASS}
      PGDATABASE: hmdm
      HMDM_PASSWORD: ${HMDM_PASSWORD}
      HMDM_PUBLIC_URL: https://farm.example.com/hmdm
      HMDM_INTERNAL_URL: http://hmdm:8080
    volumes:
      - ./android/hmdm-init.sh:/hmdm-init.sh:ro
    restart: "no"
```

The agent is the launcher of Headwind MDM ([hmdm-android](https://github.com/h-mdm/hmdm-android), Apache-2.0) with `android/agent/hmdm-android.patch`:

- the setup over adb, without the screen: `content call --uri content://com.hmdm.launcher.mcloud --method setup --arg <server> --extra deviceId:s:<serial> --extra secret:s:<secret> --extra token:s:<secret> [--extra pin:s:<pin>[,<pin>]]`; only the uid of adb shell (or root) may call it. Android 9+ also takes the same parameters as JSON on the stdin of `content write --uri content://com.hmdm.launcher.mcloud/setup` (then `content call ... --method setup` without arguments, within 60 seconds): the secret is in no command line of the device, see [TLS and setup of the agent](#tls-and-setup-of-the-agent).
- the secret comes with the setup: one APK for every farm. It is the token of the agent too: once set, `setup` and `release` need it. Every user of adb is the shell uid, the remote debug of MCloud too: without the secret nobody moves the device to another server or releases it. The release clears the token (`6.40.5-mcloud`): the next enrollment sets the agent up as a new one.
- the shared secret keeps the server (`6.40.5-mcloud`, the feature `lock`): the shared secret of Headwind MDM is the same on every agent that still has it, so a setup it authorizes (the agent has the shared secret) must keep the server of the agent (`baseUrl`, `serverProject`, `deviceId`) and its TLS trust (`pin`, `ca`); it may move the agent to the secret of its device. Another server, pin or CA needs the secret of the device as the token, or a release and a new enrollment (`./zebrunner.sh mdm enroll` installs the new agent and its setup is refused, then `./zebrunner.sh mdm release` and `./zebrunner.sh mdm enroll` again). Refused setups are logged in the device log.
- the secret of the device (`6.40.2-mcloud`, the feature `device`): with `--extra auth:s:device` (`"auth": "device"` of the staged form) the secret is the one of this device (mcloud-mdm with `MDM_ANDROID_DEVICE_KEY`) instead of the shared secret of Headwind MDM: the agent signs every request to the server (`X-MCloud-Device`, `X-MCloud-Signature`; OkHttp and the downloads, never another host), checks the signature of its configuration (an unsigned one is dropped), logs in to MQTT as `mcloud` with a password of its secret, and takes a push only signed with its secret and numbered above the last one (`PushVerifier`; a polled push is unsigned: `configUpdated` only). The setup takes any of `token`, `legacyToken` (the shared secret of an agent set up before with it) and `previousToken` (the secret of a rotated key) as the token; a setup of a running agent logs in to MQTT again at once. Without `auth` (an older mcloud-mdm) the agent keeps the protocol of Headwind MDM with the shared secret.
- the release: the push `mcloudRelease` (the admin UI) or `--method release --extra token:s:<secret>` over adb (`android/release.sh`); the agent removes its device owner (the reset password token first, Android 12 fails otherwise).
- no `android:testOnly`, no backup: adb cannot remove the device owner (`dpm remove-active-admin`: "non-test admin"), uninstall the agent (`DELETE_FAILED_DEVICE_POLICY_MANAGER`), clear its data or disable it (checked on Android 12). Android keeps the test-only flag of the moment the device owner was set: `android/enroll.sh` sets the device owner of a test-only admin again.
- no permission dialog of the agent; a crash on the first start without a configuration fixed.
- the policies of a farm (`6.40.3-mcloud`, the feature `policies`): the settings `mcloud.*` of the agent in the configuration of its device (the presets of mcloud-mdm, [Presets and commands](#presets-and-commands)) and the early policies of Headwind MDM (the system update policy, Bluetooth, the time zone) apply after every configuration update in the background (`mcloud/Policies`): Headwind MDM applied the early ones only while the main activity of the agent lived, never on a farm device after a reboot (it keeps the system launcher). The push commands `mcloud*` (`mcloud/Commands`), the health of the device in its device info (`custom3`, [Health](#health)). The release undoes what they changed (the hidden apps, stay awake, the lock screen, the private DNS, the global proxy, the uninstall blocks, the managed configurations, the CAs and the APNs of the agent; `6.40.4-mcloud`: the battery protection of Samsung back to its value before, the power menu guard off).
- the factory reset protection (`6.40.7-mcloud`, the feature `frp`; `6.40.6-mcloud` failed to set `frp-off` on a device: a policy without its list of accounts): the policy of the presets `frp-off` and `frp-accounts` (`setFactoryResetProtectionPolicy`, Android 11+) and the push `mcloudWipe`, a factory reset without the FRP data ([Factory reset protection](#factory-reset-protection)); the release clears the policy of the agent.
- the settings the device owner cannot set (`6.40.4-mcloud`, the feature `secure`): the agent requests `WRITE_SECURE_SETTINGS`, a development permission adb grants at the enrollment (`pm grant com.hmdm.launcher android.permission.WRITE_SECURE_SETTINGS`: `android/enroll.sh`, `./zebrunner.sh mdm enroll` of mcloud-agent); it writes the battery protection of Samsung (`protect_battery`) and enables its power menu guard (`mcloud/PowerGuard`, an accessibility service only the system binds: `BIND_ACCESSIBILITY_SERVICE`). `status` shows `secureSettings`, the health `secure`.
- the agent reaches its server directly (OkHttp, the downloads of its configuration): the global proxy of the preset `proxy` is for the tests, a proxy that is down never cuts the device off MDM.
- a `configUpdated` that comes while the agent fetches its configuration is no longer dropped (a job of several presets): the agent fetches it again.
- no component for the other apps of the device (an app under test): the plugin API of Headwind MDM (`PluginApiService`, its `sendPush` ran any push with the public key `LIBRARY_API_KEY`) and the stub `CheckForegroundApplicationService` are not exported, the end of an installation (`INSTALL_COMPLETE`) reaches the agent only (a signature permission, `RECEIVER_NOT_EXPORTED`), the SIM receiver ignores a broadcast without its extras (it crashed the agent). Exported still: the launcher activity (`HOME`), the setup provider (adb shell and root only), the receivers of the boot, the shutdown and the SIM (a log line), and the components of the system (`BIND_DEVICE_ADMIN`, `BIND_JOB_SERVICE`, `DUMP`).

`make agent AGENT_KEYSTORE=<keystore> AGENT_KEYSTORE_PASSWORD=<password>` builds and signs `bin/mcloud-mdm-agent.apk` in Docker (linux/amd64). Keep the key: Android updates a device owner app signed with the same key only. The build pins what it fetches: the base image by digest, hmdm-android by its commit, the Android command line tools by SHA-256 and the Gradle of the wrapper by its SHA-256 (`distributionSha256Sum`, `GRADLE_SHA256`: a wrapper of another Gradle fails the build); the Maven dependencies of Gradle are fetched without a verification file of their own.

### TLS and setup of the agent

The agent checks the server of every connection (the API, the files, MQTT over TLS) itself:

- with the pin of the setup (`pin`: base64 of the SHA-256 of the public key of the certificate of the server, like `MCLOUD_TLS_PIN` of the nodes; several comma separated, 4 at most, for a planned key change): a certificate with a pinned key is the server whatever its CA, name or dates (a self-signed certificate of the proxy is fine); the host of the server accepts no other key, even from a public CA. A new key of the proxy cuts the pinned agents off until their next setup (`./zebrunner.sh mdm enroll` of mcloud-agent): send the old and the new pin before the change.
- without a pin (an older server): the CAs of the system and the CA of the setup (`ca`, `HMDM_TLS_CA_FILE`), never a user CA of the device (Settings > Security: any user of the device may add one); the setup writes a warning into the device log.
- MQTT verifies the host name or the pin too (paho 1.2.0 ignored the answer of its host name verifier).
- every setup replaces these settings (a setup without `pin` removes the pin). The agent trusts the CA of the setup alone: it no longer installs it as a user CA of the device, and its next setup (or the release) removes the one an older agent installed; until then it trusts its saved copy.

`status` (`content call --uri content://com.hmdm.launcher.mcloud --method status`) shows `pinned`, `caTrusted` (a CA of the setup), `caInstalled` (a user CA of an older agent still on the device), `auth` (`device` or `shared`: the kind of its secret, never the secret) `secureSettings` (the grant of the enrollment) and `features=pin,staged,device,policies,secure,lock,frp` (`pin,staged,device,policies,secure,lock` before `6.40.6-mcloud`, `pin,staged,device,policies,secure` before `6.40.5-mcloud`, `pin,staged,device,policies` before `6.40.4-mcloud`, `pin,staged,device` before `6.40.3-mcloud`, `pin,staged` before `6.40.2-mcloud`, an older agent has no `features`). The staged parameters (`content write`, Android 9+): one JSON object of the names of the extras, `baseUrl` for `--arg`, `mqttPort` a number:

```bash
printf '%s' '{"baseUrl": "https://mcloud.example.com", "serverProject": "hmdm", "deviceId": "<serial>", "secret": "<secret>", "token": "<secret>", "mqttPort": 31443, "pin": "<pin>"}' \
  | adb -s <serial> shell content write --uri content://com.hmdm.launcher.mcloud/setup
adb -s <serial> shell content call --uri content://com.hmdm.launcher.mcloud --method setup
```

They are bound to their method (`/setup`, `/release` with `{"token": "<secret>"}`), taken by its next call within 60 seconds, and a call with arguments while they wait is refused. `content` exits 0 on an error too: a script looks for `Result: Bundle[` on its stdout. Checked on an Android 16 emulator (API 36): the API, the APK download and MQTT with the pin of a self-signed certificate; a wrong pin refused, also when a CA of the setup trusts the certificate; the staged setup and release; an agent of the previous patch with a CA of the setup updated in place keeps its server, its next setup removes the user CA.

The rollout of a new agent (version `6.40.7-mcloud`, code 15407; the same signing key, see [Signing key of the Android agent](#signing-key-of-the-android-agent)):

1. `make agent` with the key of the farms; `keytool -printcert -jarfile bin/mcloud-mdm-agent.apk` shows the certificate of the deployed agent.
2. Publish it: `configuration/mdm/android/mcloud-mdm-agent.apk` of MCloud (`MDM_ANDROID_AGENT_APK`), served at `/android/agent.apk`.
3. Update the devices: `./zebrunner.sh mdm enroll <devices>` of mcloud-agent (or `android/enroll.sh`) installs it over the old one (`adb install -r`, the device owner and the data stay) and sets it up again, with the pin when the server sends it and with the secret of the device when the server has `MDM_ANDROID_DEVICE_KEY`; it grants `WRITE_SECURE_SETTINGS` too (mcloud-agent with the grant: an agent updated without it reports `secure=false` and the presets that need it show "no WRITE_SECURE_SETTINGS: enroll again"). Headwind MDM could also install it (a new version of `com.hmdm.launcher` in its configurations: the agent compares the version code), but without a new setup the agent gets no pin and keeps the shared secret.

Every device gets its own configuration `mcloud-<serial>` (a copy of `Common - Minimal`) safe for a farm: the system launcher stays (`runDefaultLauncher`), the agent never grants the permissions of the apps (`ASKALL`) and installs no app but itself, no kiosk. The enrollment on the device host (`android/enroll.sh`, the device on USB, no Google account on it: Android refuses a device owner then):

```bash
MDM_URL=https://mcloud.example.com MDM_ENROLL_TOKEN=... android/enroll.sh <serial> [name]
```

It downloads `/android/agent.apk`, takes the setup of `GET /android/enroll?serial=<serial>&format=shell&staged=1` (the enrollment token; the JSON without `format` has the adb commands), installs the agent, sets the device owner, grants `WRITE_SECURE_SETTINGS` (an agent before `6.40.4-mcloud` has not requested it: the grant is skipped), sets the agent up and starts it. Without the server of the agent, `android/release.sh <serial> [--uninstall]` releases the device with `GET /android/release?serial=<serial>&staged=1` (the enrollment token).

The staged form: the arguments of every process on the device are readable by every process of the shell uid (`/proc/<pid>/cmdline`), the remote debug of the users too, so the secret no longer goes into them when the agent has the staged form (`features` of `--method status` lists `staged`; Android 9+, where `content write` exists): the setup (`{"baseUrl", "serverProject", "deviceId", "secret", "token", "mqttPort", "ca", "pin"}`) or the release (`{"token"}`) goes on the stdin of `content write --uri content://com.hmdm.launcher.mcloud/<setup|release>` (`printf`, a builtin, piped into `adb shell`), then `content call --method <setup|release>` without arguments. With `staged=1` the answer has the lines `staged=<that JSON>` and, with `MDM_ANDROID_LEGACY_SETUP=true` only, `command=<the command of the argument form>`; without `staged=1` (an older node) the command only with `MDM_ANDROID_LEGACY_SETUP=true`, `409` by default. The argument form (Android 8, an agent without the staged form) is an opt-in: with `MDM_ANDROID_LEGACY_SETUP=true` its secrets are in the command line of the device while the command runs, whoever reads them there may set the agent up or release it (the shared secret: every agent that still has it, the server and the trust of it stay since `6.40.5-mcloud`); keep it for the time of the enrollment of such devices. Lost both the server and its secret: only a factory reset removes the device owner; keep `HMDM_SHARED_SECRET` and `MDM_ANDROID_DEVICE_KEY` with the signing key of the agent.

### Per-device secrets

Headwind MDM knows one secret, `SHARED_SECRET`: the signature of the requests of every agent, the MQTT password of every agent (and the user `hmdm` of its broker reads every topic), the token of the setup and the release over adb. Whoever reads it from one device (root, a debug build, a backup) could act as every agent and release every device. So mcloud-mdm stands between the agents and Headwind MDM, and every agent `6.40.2-mcloud`+ gets a secret of its own device:

- The secret of a device: `HMAC-SHA256(MDM_ANDROID_DEVICE_KEY, "mcloud-mdm/android/device-secret/v1\n" + serial)`, 64 hex characters. Derived, not stored: the gateway and the MQTT proxy compute it without a database, nothing new to back up but the key in `mdm.env`, the same key gives the same secrets after a restore; a rotation is a new key with the old one as `MDM_ANDROID_DEVICE_KEY_PREVIOUS` until every agent is set up again. It is accepted only for a device of Headwind MDM (Delete in the admin UI ends it, its MQTT connection is closed). The agent keeps it as its token: `setup` and `release` over adb need it.
- The gateway (the device listener, `/hmdm/rest/...` and `/hmdm/files/...`, the agent paths the proxy publishes): an agent with its own secret signs every request: `X-MCloud-Device: <serial>`, `X-MCloud-Signature: v1=<hex HMAC-SHA256(secret, "mcloud-mdm/android/request/v1\n" + serial + "\n" + method + "\n" + URI as sent + "\n" + hex SHA-256 of the body)>`. The gateway checks it, checks that the request is about that device (the number in the path, `deviceId` of `/rest/public/sync/info`; the files of the configurations are for every device), and forwards it to Headwind MDM with the `X-Request-Signature` of `SHARED_SECRET` Headwind MDM expects (`secure.enrollment=1`). The configuration it answers is signed for the agent: `X-Response-Signature: <hex HMAC-SHA256(secret, "mcloud-mdm/android/config/v1\n" + serial + "\n" + data)>` (`data`: the part after `"data":`, without white space, as the agent reads it); the agent refuses a configuration without it. No timestamp: the clocks of test devices are changed by the tests; TLS (with the pin of `HMDM_TLS_PIN`) carries them.
- The MQTT proxy (`MDM_ANDROID_MQTT_LISTEN`; stf-proxy terminates TLS on 31443 in front): an agent with its own secret connects as the user `mcloud`, its serial as the client ID, the password `HMAC-SHA256(secret, "mcloud-mdm/android/mqtt/v1\n" + serial)`. The proxy connects it to the broker of Headwind MDM (`HMDM_MQTT_BROKER`) as `hmdm` with the client ID of the device; the agent may subscribe to the topic of its own serial only, publishes nothing, has no will message (the connection is closed otherwise). The credentials of the broker never reach a device.
- The signed pushes: every push the proxy passes to an agent with its own secret is wrapped: `{"mcloud": 1, "seq": <n>, "msg": "<the message of Headwind MDM as it is>", "sig": "<hex HMAC-SHA256(secret, "mcloud-mdm/android/push/v1\n" + serial + "\n" + n + "\n" + msg)>"}`. `n` is the time in milliseconds, always above the last one (`android-push-seq` of `MDM_DATA_DIR` keeps it over restarts and a clock that goes back); the agent refuses a push that is not signed, signed with another secret, or not above the last number it accepted (an old or replayed push), and logs it. The numbers come from the server, the clock of the device does not matter. An HMAC with the secret of the device rather than a signing key of the server: Android 8 (the oldest agent, API 26) has no Ed25519, the secret is on both ends anyway, and a secret read from one device forges pushes for that device only. Pushes over HTTP polling (the farm configuration uses MQTT, `pushOptions=mqttWorker`) are not signed: such an agent acts on `configUpdated` only (it loads its signed configuration) and logs the others.
- An agent before `6.40.2-mcloud` (or one not set up again yet) keeps the shared secret: the gateway passes its requests as they are and the proxy its pushes, while `MDM_ANDROID_SHARED_SECRET_ALLOWED` is `true`, but never for a device that used its own secret once (`android-agents.json` of `MDM_DATA_DIR`: no downgrade with the shared secret). Every agent may subscribe to its own topic only, the older ones too.

The setup of an agent with its own secret: its `status` lists the feature `device` (`features=pin,staged,device` of `6.40.2-mcloud`, more features in the later agents) and shows `auth=device` or `auth=shared` (the secret it has). `GET /android/enroll?...&staged=1` answers, besides `staged=` and `command=` (the shared secret, while allowed for the device; `command=` with `MDM_ANDROID_LEGACY_SETUP=true`), `staged_device=<JSON>` and `command_device=<command>` (the argument form, Android 8, with `MDM_ANDROID_LEGACY_SETUP=true`) with `MDM_ANDROID_DEVICE_KEY`: the secret of the device, `"auth": "device"`, `token` (the secret of the device), `legacyToken` (the shared secret, while allowed for the device: the token of an agent set up before with it) and `previousToken` (the secret of the previous key). The shared secret is allowed for a device while `MDM_ANDROID_SHARED_SECRET_ALLOWED` is `true` and its agent never used its own secret (the registry of the agents): a node gets it for no device whose agent has its own secret. The agent takes the setup when any of the tokens is its secret. `GET /android/release?...&staged=1` answers `staged_device={"token", "legacyToken", "previousToken"}` and `command_device=` the same way. The node picks the form of the agent: `staged_device` for an agent with the features `device` and `staged` on Android 9+, `command_device` for one with `device` on Android 8, else the forms of the shared secret (`android/enroll.sh`, `android/release.sh`, `./zebrunner.sh mdm` of mcloud-agent).

Which secret each agent has: `/android/status` (`auth=device|device-previous|shared|unknown`, `auth_seen_at`), the admin UI (the status of a device on the shared secret: "shared secret: enroll again"), `GET /api/android/agents` of the admin listener, and `docker exec mcloud-mdm /opt/zebrunner/mcloud-mdm -android-agents` (the doctor of MCloud): `android agents: <n> device secret, <n> previous device key, <n> shared secret, <n> not seen (...)` and a line per agent to set up again. `unknown`: no request or MQTT connection since the registry knows it (the agents connect to MQTT at once after a restart of mcloud-mdm). The devices of the farm only: a device of Headwind MDM without the configuration `mcloud-<serial>` (e.g. its sample device) is not counted.

The migration of a running farm:

1. Update MCloud (it generates `MDM_ANDROID_DEVICE_KEY` into `mdm.env` and routes `/hmdm` and 31443 through mcloud-mdm) and mcloud-agent; publish the agent `6.40.2-mcloud`+ (the same signing key) as `configuration/mdm/android/mcloud-mdm-agent.apk`. The agents keep working with the shared secret while `MDM_ANDROID_SHARED_SECRET_ALLOWED=true` (an earlier farm keeps it, [Upgrade from the earlier defaults](#upgrade-from-the-earlier-defaults)).
2. `./zebrunner.sh mdm enroll <devices>` of mcloud-agent on every node: it installs the new agent over the old one (the device owner and the data stay) and sets it up with the secret of its device (`legacyToken` lets it in). Then `auth=device` in the status.
3. When the doctor of MCloud (or `mcloud-mdm -android-agents`) shows no agent on the shared secret: `MDM_ANDROID_SHARED_SECRET_ALLOWED=false`. Optionally change `HMDM_SHARED_SECRET` then (Headwind MDM and mcloud-mdm together, no device has it any more).

### Presets and commands

A preset is a part of the configuration `mcloud-<serial>` of the device: user restrictions, fields of Headwind MDM and settings of the agent (`applicationSettings` of `com.hmdm.launcher`: `mcloud.stayOn`, `mcloud.keyguardOff`, `mcloud.lockInfo`, `mcloud.autoTime`, `mcloud.freeze` (the day it was turned on: on again it keeps it), `mcloud.hidePlayStore`, `mcloud.hideAlerts`, `mcloud.privateDns`, `mcloud.batteryLimit`, `mcloud.powerGuard`, `mcloud.frpOff`, `mcloud.frpAccounts` and `proxy` of Headwind MDM). Headwind MDM pushes `configUpdated` on a change, the agent applies it and the next sync (the device info, every 15 minutes) shows it. Off writes the value that undoes it (`0`, `auto`): the agent turns the policy back. A preset or a command of the agent `6.40.3-mcloud` (`6.40.4-mcloud`: `battery-limit`, `power-menu-off`; `6.40.7-mcloud`: `frp-off`, `frp-accounts`, Wipe) is refused for an older agent (the installed version of the device info, not `launcherVersion` of Headwind MDM, which is the version of the configuration: `6.40`; unknown before the first sync of the device, so the set of its enrollment runs). The state of a preset with settings needs the configuration read by its ID (the search of Headwind MDM has no settings): mcloud-mdm keeps them 2 minutes.

| Preset | Android | Checked |
| --- | --- | --- |
| `swupdate-postpone` | `SystemUpdatePolicy` postpone (30 days) | emulator: `type: 3` |
| `swupdate-freeze` | a freeze period of `SystemUpdatePolicy` (Android 9+): 90 days from the day it is turned on, every year (with postpone outside of it); Android wants 60 days between two freeze periods (refused earlier, in the device log) | emulator: `freezes: [Nov 30 - Feb 27]` |
| `playstore-off` | `com.android.vending` hidden: no app updates (Chrome, WebView, the apps under test) | emulator: hidden, back after the release |
| `screen-on` | `STAY_ON_WHILE_PLUGGED_IN` = 7 (any charger) | emulator |
| `keyguard-off` | `setKeyguardDisabled`, without a PIN or password only | emulator: `locksettings get-disabled` true |
| `lockscreen-info` | `setDeviceOwnerLockScreenInfo`, the text with `%DESCRIPTION%` and `%NUMBER%` (default `%DESCRIPTION% (%NUMBER%)`) | emulator |
| `muted` | `disallow_unmute_device`: Android mutes the device | emulator: `mMasterMute=true` |
| `calls-sms-off` | `no_outgoing_calls`, `no_sms` | emulator: restrictions active |
| `airplane-locked` | `no_airplane_mode` (Android 9+) | emulator: restriction active |
| `crash-dialogs-off` | `no_system_error_dialogs` (Android 9+): no "keeps stopping" or "isn't responding" dialog | emulator: restriction active |
| `alerts-off` | the cell broadcast app hidden (the AOSP, Google, Samsung ones), `no_config_cell_broadcasts` | emulator: both apps hidden |
| `datetime-auto` | the time and the time zone of the network (`setAutoTimeEnabled`), `no_config_date_time` | emulator: restriction active |
| `proxy` | `setRecommendedGlobalProxy` of `host:port` (the setting `proxy` of Headwind MDM) | emulator: `global_http_proxy_host`; the agent keeps its server with the proxy down |
| `private-dns` | `setGlobalPrivateDnsModeSpecifiedHost` (Android 10+), off: automatic | emulator: `dns.google`, back to `opportunistic` |
| `battery-limit` | Samsung: the battery protection Maximum (`protect_battery` = 1: charging stops at 80%; 3 is Basic, 0 off); off: the value the device had before. Other makers: nothing (the device log tells it) | Galaxy S24 (Android 14): `mProtectBatteryMode: 1`, not charging at 100%; off: back to 0; emulator: the log |
| `power-menu-off` | the power menu guard: an accessibility service of the agent closes the power menu of the system UI (`sec_global_actions_*` of Samsung, `global_actions_*` of AOSP) as soon as it opens: the side button, the quick panel, the lock screen; Restart is in it too (the command Reboot restarts the device). adb `reboot -p` is not stopped. Some apps (banking) refuse to run with an accessibility service | Galaxy S24: the menu of the quick panel gone after 0.9 s (its open animation included), "Power off" needs a second tap there; emulator: the menu closed |
| `bluetooth-off` | Bluetooth off, `no_bluetooth` | Pixel 3 XL: restriction active, Bluetooth off; removed: restriction gone |
| `erase-off` | `no_factory_reset` | Pixel 3 XL: restriction active |
| `frp-off` | `setFactoryResetProtectionPolicy` with FRP disabled (Android 11+): no account after a reset in the recovery mode; wins over `frp-accounts`; off: the policy cleared | not on a device yet |
| `frp-accounts` | `setFactoryResetProtectionPolicy` with the Google accounts of the farm (Android 11+): its parameter, or `MDM_ANDROID_FRP_ACCOUNTS` when empty; off: the policy cleared | not on a device yet |
| `wifi-locked` | `no_config_wifi` | Pixel 3 XL: a local restriction of the user, active; removed |
| `accounts-off` | `no_modify_accounts` | |
| `users-off` | `no_add_user` | |

"emulator": an Android 16 emulator (API 36, Google Play image) with the agent `6.40.3-mcloud`; `battery-limit` and `power-menu-off` with `6.40.4-mcloud` on an Android 14 emulator (`tests/android_e2e.sh` checks most of them on Android 14, where the audio dump has no master mute: the restriction is checked), "Pixel 3 XL": Android 12. The agent always sets `no_safe_boot`. `no_debugging_features`, `no_install_apps` and `no_uninstall_apps` are never offered: they break adb.

The commands are push messages (MQTT); the agent writes what it did into the device log of Headwind MDM, the admin UI shows it and marks a command delivered by its "Got Push Message". Checked on a Pixel 3 XL, Android 12, the `mcloud*` ones on the Android 16 emulator:

| Command | Push | Result |
| --- | --- | --- |
| Sync the configuration | `configUpdated` | the configuration and the device info |
| Reboot | `reboot` | rebooted, the agent connects again by itself |
| Run a shell command | `runCommand` | `sh -c` as the app of the agent (not the adb shell), the output (3000 characters) in the log |
| Run an app | `runApp` | the launcher activity, optional action, data, extras |
| Clear the data of an app | `clearAppData` | `clearApplicationUserData`, "cleared" in the log |
| Uninstall an app | `uninstallApp` | silent; the agent itself is refused |
| Grant the runtime permissions | `grantPermissions` | `grant`: granted and fixed by the policy; `default`: back to the user (patched: the farm configuration would only reset them) |
| Take a bug report | `mcloudBugreport` | `requestBugreport`: Android asks in a notification to share it (Share in the session), the agent saves it: `adb pull /sdcard/Android/data/com.hmdm.launcher/files/bugreports/bugreport-<time>.zip` (the path in the log) |
| Install an app from a URL | `mcloudInstall` | silent install of an https URL, or http with its SHA-256 (checked: a wrong sum is refused); 1 GB at most; not the agent itself. Directly, not through the global proxy |
| Set the managed configuration of an app | `mcloudAppConfig` | `setApplicationRestrictions` of a JSON object (strings, integers, booleans, string lists, objects); empty: removed |
| Block the uninstall of apps | `mcloudUninstallBlock` | `setUninstallBlocked` (`block`, `allow`) |
| Hide or show apps | `mcloudHideApp` | `setApplicationHidden`; not the agent |
| CA certificate | `mcloudCaCert` | `installCaCert` of a PEM (sent as base64 DER), `remove`, `remove-all` (every user CA); the agent never trusts a user CA |
| Add or forget a Wi-Fi network | `mcloudWifi` | `addNetwork` (`wpa2`, `wpa3`, `open`, hidden) and connects; `forget`: the networks of the agent. The password is never kept: `***` in the history, not in a set or a schedule |
| Set or clear an APN | `mcloudApn` | `addOverrideApn` (Android 9+) for the operator of the SIM or MCC+MNC; `clear`: the APNs of the operator |
| Open a screen | `intent` | an activity by its action, e.g. `android.settings.WIFI_SETTINGS` |
| Send a broadcast | `broadcast` | action, package, data, extras |
| Delete a file, a directory; empty a directory | `deleteFile`, `deleteDir`, `purgeDir` | the shared storage (`/sdcard/<path>`), no `..`, never the root |
| Clear the downloads of the agent | `clearDownloadHistory` | |
| Exit the kiosk, permissive mode | `exitKiosk`, `permissiveMode` | no effect: the farm configuration has no kiosk |
| Open the admin screen of the agent | `adminPanel` | opens WITHOUT the password: whoever sees the screen can change the server and clear the restrictions |
| Release the device | `mcloudRelease` | the device owner removed, the changes of the presets and commands undone |
| Wipe the device | `mcloudWipe` | a factory reset with `WIPE_RESET_PROTECTION_DATA` (`wipeDevice` on Android 14+, `wipeData` before), `external`: `WIPE_EXTERNAL_STORAGE` too; only with `"confirm": "WIPE"`, never in a set or a schedule ([Factory reset protection](#factory-reset-protection)); not on a device yet |
| Any push message | any type | a JSON payload; `mcloudRelease` and `mcloudWipe` only by their commands |

The history of the commands is kept in memory (the last 300). The agent also starts its services at every start of its process (the patch: a watchdog): `BOOT_COMPLETED` did not reach it once after a reboot on Android 12, and the system launcher of a farm device never starts it.

### Factory reset protection

A factory reset the device does not trust (the recovery mode, the bootloader) leaves it at its Setup Wizard asking for the password of the Google account it had (Factory Reset Protection, FRP): a farm device signed in to a test account then needs a person with that password. The reset also removes the device owner and turns adb off, so it needs a person on site anyway. `erase-off` forbids the reset in Settings; two presets decide what the device asks for after a reset in the recovery mode, on Android 11+ (`setFactoryResetProtectionPolicy` of the device owner; below Android 11 or on a device without the FRP data the device log tells it is not supported):

- `frp-off`: FRP disabled: the Setup Wizard asks for no account. It wins over `frp-accounts`.
- `frp-accounts`: FRP stays, but only the Google accounts of the farm unlock the device, not the account a tester signed in with. The accounts are the parameter of the preset or, empty, `MDM_ANDROID_FRP_ACCOUNTS` of `mdm.env` (a saved set keeps the empty parameter: it takes the setting of the moment). An account is the user ID of the Google account, digits: `resourceName` `people/<ID>` of the People API (`people/me`, e.g. in its API Explorer signed in to the account), not its email.
- off (both): the policy of the agent is cleared (`null`), the account of the device unlocks it again; the release clears it too.

Samsung honours the policy (through Knox); its Reactivation Lock (a Samsung account, Settings > Security) is separate: sign the devices out of their Samsung account or turn it off.

The command Wipe the device (`mcloudWipe`) erases the device itself with its FRP data (`WIPE_RESET_PROTECTION_DATA`; `WIPE_EXTERNAL_STORAGE` too when checked): it comes back to its Setup Wizard without asking for an account, whatever the presets. The agent writes the wipe into the device log and waits 10 seconds for it to reach the server. The device leaves MDM and adb is off, so the admin UI asks to type `WIPE` (the API refuses the command without `"confirm": "WIPE"`), and a set or a schedule never keeps it. To enroll the device again: someone on site passes the Setup Wizard without an account, turns the developer options and USB debugging on and accepts the key of the host, then `./zebrunner.sh mdm enroll <device>` of mcloud-agent (or `android/enroll.sh`); the server keeps its configuration `mcloud-<serial>`, so its presets apply again at its first sync.

### Health

The agent `6.40.3-mcloud` reports the health of its device in `custom3` of its device info (every sync and every 15 minutes): `{"mcloud": 1, "temp": <battery, C>, "health": "good|overheat|dead|over_voltage|failure|cold|unknown", "plugged": "ac|usb|wireless|", "charging": <bool>, "voltage": <mV>, "storage_free_mb", "storage_total_mb", "uptime_s", "secure": <WRITE_SECURE_SETTINGS granted, 6.40.4-mcloud>}`. `GET /api/android` has it as `health` with the `problems` of a farm device: a battery at 45 C or more, a battery health other than good (not the overheat of a cool battery that is plugged in: the charging pause of the battery protection of a Pixel, "Charging on hold to protect battery"), no charger, a battery under 15% that does not charge, less than 1 GB or 5% of free storage, `battery-limit` or `power-menu-off` on without `WRITE_SECURE_SETTINGS` (enroll again). A Samsung with `battery-limit` is "not charging" above 80%: no problem. The admin UI shows the temperature and the problems as the state of the device, Problems selects them.

### Power on with the charger

A device that ran flat (a weak USB port, a power cut) waits on its charging screen once the power is back: the bootloader decides it, neither Android nor MDM can. `android/autoboot.sh <serial> on|off` on the host of the device reboots it into its bootloader, sets `fastboot oem off-mode-charge 0` (on: it boots when it gets power) or `1` (off) and boots it again (about a minute out of adb: when nobody uses it). Google Pixel only (another maker with `FORCE=true`, if its bootloader has the command); a Pixel 8 is reported to boot with the power by default (not checked here). Samsung has no fastboot: only Knox does it (`SystemManager.setForceAutoStartUpState`, the policy "Set Power ON when connected to power source" of the Knox Service Plugin). Looked for on a Galaxy S24 (Android 14) without Knox, from the init scripts and the settings, not with a device powered off: the charging mode (`on charger`: the services `lpm`, `sbm_c` of the class `sec-charger`) starts no adbd (`disabled`, no trigger of the charging mode starts it), so the host cannot boot it over adb; no setting or property the adb shell can write is about it. So on Samsung the farm keeps its devices from powering off instead: `battery-limit` keeps the battery healthy on its charger, `power-menu-off` closes the power menu, the health reports a missing charger and a low battery that does not charge. The host needs `fastboot` and the USB permissions of the bootloader. Checked with stubs only so far: try it on one device of each model first.

## Infrastructure

A stack per farm next to its MCloud (not one for all the farms: the farms of different customers stay apart, and a farm already has its domain, its certificate, its proxy and its LDAP login). Shared by the farms: the APNs push certificate (the same one in every NanoHUB, renewed once a year) and the signing key of the agent (one APK). Per farm: `MDM_ENROLL_TOKEN`, `HMDM_SHARED_SECRET`, `HMDM_PASSWORD`, `HMDM_MQTT_ADMIN_PASSWORD` and the supervision identity (a device moving to another farm is supervised again). About 1.5-2 GB of RAM per farm, mostly Headwind MDM.

| Part | iOS | Android |
| --- | --- | --- |
| containers | NanoHUB + MySQL 8.4 | Headwind MDM (amd64, Tomcat) + PostgreSQL + `hmdm-init` |
| shared | mcloud-mdm (SCEP, the enrollment, the admin UI) | mcloud-mdm (the enrollment, the agent APK, the admin UI) |
| the proxy of MCloud publishes | `/mdm`, `/checkin` (NanoHUB), `/scep`, `/mdm/enroll` (mcloud-mdm) | `/android/enroll`, `/android/release`, `/android/agent.apk` (mcloud-mdm), `/hmdm/` (the agent paths of Headwind MDM), MQTT over TLS 31443 |
| from the devices | https to the domain of the farm | https to the domain of the farm, TLS to its port 31443 |
| outbound | APNs: `api.push.apple.com` 443 | none (no Google services) |
| secrets | the APNs push certificate, the supervision identity, `MDM_ENROLL_TOKEN` | the signing key of the agent, `MDM_ANDROID_DEVICE_KEY` (the secrets of the agents), `HMDM_SHARED_SECRET` (between mcloud-mdm and Headwind MDM; the agents before `6.40.2-mcloud`), `HMDM_PASSWORD`, `HMDM_MQTT_ADMIN_PASSWORD` (the publisher of the MQTT broker) |
| on the device host | go-ios: supervision, the profile, `ios pair`, Developer Mode | adb: `android/enroll.sh`, `android/release.sh` |
| the device | supervised (`ios prepare`, it erases) once | no account, a single user; no factory reset |

`proxy.conf` is the MDM part of stf-proxy ([MCloud and mcloud-agent](#mcloud-and-mcloud-agent)): every published path and MQTT only from the fixed public addresses of the site of the farm (its devices and its nodes leave it by them); the API of NanoHUB, the device listener of mcloud-mdm and the web panel of Headwind MDM stay inside; the admin UI is an ssh tunnel by default, optionally `/mcloud/mdm/` for the admins of STF (LDAP). Every location sets `X-Forwarded-Proto` (the scheme of the proxy, or of a trusted proxy in front of it), `X-Forwarded-For` and `X-Real-IP` (the address of the connection): the forwarding headers of a client never reach NanoHUB, mcloud-mdm or Headwind MDM.

## MCloud and mcloud-agent

Everything goes through the domain and the proxy of the farm: no DNS name, certificate or secret of its own for the nodes.

MCloud (zebrunner/mcloud):

- the compose profile `mdm` (as `adb-relay`): `mdm`, `mdm-nanohub`, `mdm-mysql`, `hmdm`, `hmdm-postgres`, `hmdm-init`, switched on by `MDM_ENABLED=true` of `.env`; the image tags in `TAG_*`;
- `zebrunner.sh setup` generates `mdm.env` (mode 600, not the `variables.env` of STF): `MDM_ENROLL_TOKEN`, `MDM_ADMIN_TOKEN`, `NANOHUB_API_KEY`, `MYSQL_PASSWORD`, `HMDM_SQL_PASS`, `HMDM_PASSWORD`, `HMDM_SHARED_SECRET`, `HMDM_MQTT_ADMIN_PASSWORD` (`hmdm` only); `MDM_PUBLIC_URL` is `STF_URL`;
- a self-signed certificate of `STF_URL` or one of a private CA: `setup` and `start` give `mdm` its CA as `MDM_TLS_CA_FILE` and `HMDM_TLS_CA_FILE` (`STF_URL_CA_FILE` of `.env`, the folder `configuration/ca`), so the enrollment profile of iOS installs it and the setup of the Android agents gives it to them ([https of MCloud](https://github.com/zebrunner/mcloud#a-self-signed-certificate-or-one-of-a-private-ca)); none for a certificate of a public CA;
- stf-proxy: the locations of `proxy.conf` (the addresses of the site and `MDM_ENROLL_TOKEN` rendered by the setup), its stream server on 31443 with the certificate of stf-proxy (`configuration/stf-proxy/ssl`), port 31443 published; a farm whose TLS ends before stf-proxy (a load balancer) terminates 31443 there too;
- the admin UI on `127.0.0.1:${MDM_ADMIN_PORT}` (9101) of the server only, by default: an ssh tunnel (`ssh -L 9101:127.0.0.1:9101 <server>`, then `http://127.0.0.1:9101`); optionally (`MDM_ADMIN_PUBLIC=true`) `/mcloud/mdm/` behind `/_hub_auth/admin` (the admins of STF) with `Host: $http_host` (the UI compares it with the Origin of its POSTs).

The API of the nodes (the device listener, `Authorization: Bearer <MDM_ENROLL_TOKEN>` injected by stf-proxy; `format=shell` answers `key=value` lines instead of JSON):

| Request | Answer |
| --- | --- |
| `GET /mdm/enroll?udid=<udid>` | the enrollment profile of an iOS device (a one-time SCEP challenge) |
| `GET /mdm/status?udid=<udid>` | `known`, `enrolled`, `checked_out`, `enrolled_at`, `last_seen_at`, `product`, `os_version`, `serial`, `unlock_token`: the webhook, the device is not touched |
| `POST /mdm/release?udid=<udid>` | 202 `command=<uuid>`: `RemoveProfile` of the enrollment profile, the device leaves MDM with every MDM profile (it stays supervised); 409 for a device that is not enrolled |
| `GET /android/agent.apk` | the agent |
| `GET /android/enroll?serial=<serial>[&name=<name>][&staged=1]` | the setup of the agent (`format=shell`: its `adb shell` command; with `staged=1` the lines `staged_device=<JSON>`, `command_device=<adb shell command>` (the secret of the device), `staged=<JSON of the staged form>` and `command=<adb shell command>` (the shared secret), the ones allowed, [Per-device secrets](#per-device-secrets)) |
| `GET /android/status?serial=<serial>` | `known`, `device_owner`, `last_sync_at`, `agent_version`, `model`, `os_version`, `managed`, `presets`, `auth`, `auth_seen_at`: Headwind MDM and the registry of the agents, the device is not touched |
| `GET /android/release?serial=<serial>[&staged=1]` | the release of the agent without the server, with the tokens of that device (the serial is required, `400` without it; with `staged=1` the lines `staged_device=`, `command_device=`, `staged=`, `command=` as for the setup; the `adb shell` commands with `MDM_ANDROID_LEGACY_SETUP=true` only) |

mcloud-agent (zebrunner/mcloud-agent): `./zebrunner.sh mdm <status|enroll|release|supervise> <devices>` with the `MCLOUD_URL` and the `MCLOUD_NODE_TOKEN` of `./zebrunner.sh join` (no new setting): stf-proxy checks the node token (`GET /api/v1/nodes/self` of stf-api) and calls mcloud-mdm with `MDM_ENROLL_TOKEN`. `status` asks the server only. `enroll` and `release` take the lock of the device, stop its containers (if it has any: a new device has none yet), run a one-shot container of the image of its connector (`docker run --rm --entrypoint ...` with the USB device and the volumes of the connector: `mcloud-key-volume` of adb, `<device>-lockdown` of the pairing), then start its containers again:

- Android (adb): `GET /android/agent.apk` into the connector, `GET /android/enroll?serial=<udid>&name=<name>&format=shell&staged=1` (the staged form and the `adb shell` command of the setup), `adb install -r`, `dpm set-device-owner com.hmdm.launcher/.AdminReceiver`, `pm grant com.hmdm.launcher android.permission.WRITE_SECURE_SETTINGS`, the setup (staged when the agent has it), `am start`; the release: `GET /android/release?serial=<udid>&staged=1`. `android/enroll.sh` and `android/release.sh` are the reference.
- iOS (go-ios, `/var/lib/lockdown` of the connector): `GET /mdm/enroll?udid=<udid>&name=<name>` (a profile with a one-time challenge), `ios profile add --p12file=<supervision identity>`; `ios pair --p12file` after a lost pairing. `supervise`: `ios erase`, `ios activate`, `ios prepare` with the certificate of the identity and every skip key, `ios devmode enable`, the Wi-Fi profile of the farm, then the enrollment; WebDriverAgent of the connector continues the Setup Assistant of iOS 26.
- later: the udev and systemd hook of a connected device enrolls a device that is not enrolled.

### Node binding

Every node has the same `MDM_ENROLL_TOKEN` behind stf-proxy: without more, a node could ask the MDM about any device of the farm, release it, enroll another udid or take the setup and the release of the Android agents with their secrets. With `MDM_ENFORCE_NODE_BINDING=true` (the default; it needs `MDM_STF_URL` and `MDM_STF_TOKEN`):

- stf-proxy passes the label of the node of the token in `X-MCloud-Node` (stf-api answers it to the `auth_request`, `proxy.conf`; the header of the client is overwritten);
- every node call names its device (`udid` or `serial`, also `GET /android/release` and `GET /mdm/enroll` then) and mcloud-mdm asks STF (`GET /api/v1/devices/<serial>`, `MDM_STF_TOKEN`: an admin who sees every device) for its `node`: another node, a device STF does not know or no node: `403 forbidden`, logged with the node and the device; STF does not answer: `503`, nothing done;
- no `X-MCloud-Node` (an stf or an mcloud without it): every node call is refused (`403`), logged as an error to update them; fail closed;
- the SCEP challenge of an enrollment profile is bound to its udid: it signs only a CSR whose subject is the one of that device (`mcloud-mdm-<udid>-...`).

`MDM_ENFORCE_NODE_BINDING=false` (an earlier farm until its STF and proxy pass the node, logged at the start): every node acts on every device as before: it releases any device (`RemoveProfile` of iOS, the release of Android), renames and enrolls it, and gets the secret of every Android agent. mcloud-mdm has no other source of the node of a device than STF (the node of an enrollment is no proof: a device moves to another node), so it does not limit these calls without the binding: turn it on. A node gets the shared secret of Headwind MDM only for a device whose agent never used its own secret, and none with `MDM_ANDROID_SHARED_SECRET_ALLOWED=false`.

Not covered (follow-ups): NanoHUB does not give the identity of a device to the webhook, so the udid of an `Authenticate` is not compared with the subject of its identity (the server sets that subject, [Device identities](#device-identities)).

## Keys and certificates

| Key | Made | Valid | Where | Lost | Leaked |
| --- | --- | --- | --- | --- | --- |
| The APNs push certificate and its key | once for all the farms, by Apple | 1 year, renewed | NanoHUB (the admin UI uploads it) | every iOS device enrolls again | it wakes the devices up, no command: the commands come from NanoHUB only |
| The supervision identity | once per farm (or per customer) | 10 years | the device hosts (`MDM_SUPERVISION_P12` of mcloud-agent) | no silent pairing and no profile over USB: every iOS device is erased to be supervised again | with USB access to a device: a silent pairing, any profile |
| The signing key of the Android agent | once for all the farms | 27 years | the build machine only, at `make agent` | no update of the agent: every Android device is reset to factory settings | a modified agent installed over adb as an update of the device owner |
| The SCEP CA | by mcloud-mdm, at its first start | 10 years | `/data/scep` of mcloud-mdm (the volume `mcloud-mdm-data`) | every iOS device enrolls again | device identities of the MDM for anybody |
| `mdm.env` of MCloud | by `./zebrunner.sh setup` | - | the server of MCloud | Android: the device owner goes with a factory reset only (`MDM_ANDROID_DEVICE_KEY`, `HMDM_SHARED_SECRET`) | the API of NanoHUB, the release of the Android agents over adb, the identity of every agent (`MDM_ANDROID_DEVICE_KEY`: rotate it, [Per-device secrets](#per-device-secrets)) |

Keep every one of them in the store of the secrets (two copies at least): none can be made again with the same effect.

### APNs push certificate

Apple issues it to an Apple ID for a push CSR signed by an MDM vendor. Use an Apple ID of the company, not a personal one: only the same Apple ID renews it.

```bash
openssl req -new -newkey rsa:2048 -nodes -keyout push.key -out push.csr -subj "/CN=MCloud MDM push/O=<company>/C=<country>"
chmod 600 push.key
```

1. The vendor signature of `push.csr`, one of:
   - [mdmcert.download](https://mdmcert.download): a free signing service (a third party; its terms of use apply): upload `push.csr`, get the signed request;
   - an own MDM vendor certificate (`MDM CSR` of Apple Developer, an organization, granted by Apple on request) and `mdmutil mdmcsr-sign -apns-csr push.csr -mdmcsr-private-key <vendor key> -mdmcsr-certificate <mdm.cer> ...`.
2. [identity.apple.com/pushcert](https://identity.apple.com/pushcert) with the Apple ID: Create a Certificate, upload the signed request, download the certificate (`MDM_..._Certificate.pem`).
3. The admin UI, the tab Push certificate: the certificate and `push.key` (or `POST /api/pushcert` of the admin UI with `{"pem": "<certificate><key>"}`). Not straight into NanoHUB: mcloud-mdm keeps the topic of the certificate, without it `/mdm/enroll` answers 503.

The renewal, every year before `openssl x509 -in <certificate> -noout -enddate`: a new signed request (step 1), Renew of the same certificate at identity.apple.com (Renew keeps its topic; Create gives a new topic and every iOS device enrolls again), the admin UI. The key may stay.

### Supervision identity

```bash
ios prepare create-cert    # go-ios: supervision-cert.pem, supervision-cert.der, supervision-private-key.pem, ... here
openssl rand -base64 24    # the password of the PKCS#12 file
openssl pkcs12 -export -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 -inkey supervision-private-key.pem -in supervision-cert.pem -out supervision.p12 -name "<farm> supervision"
chmod 600 supervision.p12 supervision-private-key.*
```

3DES: go-ios reads it (checked with OpenSSL 3 and LibreSSL of macOS). The supervision of a device (it erases the device): `ios prepare --certfile=supervision-cert.der --orgname=<organization> --skip-all`. The device hosts get `supervision.p12` and its password (`MDM_SUPERVISION_P12`, `MDM_SUPERVISION_P12_PASSWORD` of mcloud-agent), readable for their user only; a device supervised with another identity needs an erase.

### Signing key of the Android agent

```bash
keytool -genkeypair -keystore agent.jks -storetype PKCS12 -alias mcloud -keyalg RSA -keysize 3072 -validity 10000 -dname "CN=MCloud MDM agent, O=<company>"
chmod 600 agent.jks
AGENT_KEYSTORE_PASSWORD=... make agent AGENT_KEYSTORE=agent.jks
```

One key and one APK for all the farms. Android updates a device owner app signed with the same key only: `keytool -printcert -jarfile bin/mcloud-mdm-agent.apk` shows the certificate of an APK; compare it before a deployment.

### Generated by MCloud

`mdm.env` (`./zebrunner.sh backup` copies it) and the SCEP CA:

```bash
docker cp mcloud-mdm:/data ./mcloud-mdm-data    # scep/ca.key, scep/ca.pem, identities.json, state.json
```

## Deployment of a farm

Once for all the farms: the image of mcloud-mdm, the signing key of the agent and the agent APK (`make agent`), the APNs push certificate (renewed once a year with the same Apple ID), see [Keys and certificates](#keys-and-certificates).

Per farm (a test farm first):

1. The public addresses of the site: `curl ifconfig.me` from a node and from a device on the Wi-Fi of the farm. A device in the network of the server of MCloud may reach it by its private address: add that network too, and check the NAT loopback to the public address.
2. Port 31443/tcp of the server of MCloud open for the addresses of the site (a firewall, a security group of AWS); 443 is open already.
3. `MDM_ENABLED=true`, the addresses of the site, `./zebrunner.sh setup` (it generates `mdm.env`); keep `mdm.env` in the store of the secrets too: without `HMDM_SHARED_SECRET` and the server the device owner goes with a factory reset only.
4. `./zebrunner.sh start`; the checks: from another address `/mdm`, `/hmdm/...` and 31443 refuse; from the site `/android/agent.apk` answers, `openssl s_client -connect <farm>:31443` verifies; `/hmdm/` (the web panel) answers 404; the admin UI answers through the ssh tunnel (`/mcloud/mdm/` asks for the sign-in of STF when it is published).
5. The admin UI, iOS: the push certificate.
6. The supervision identity of the farm on its nodes ([Supervision identity](#supervision-identity)).
7. Android: the accounts (Google) off the devices, `./zebrunner.sh mdm enroll <devices>` of mcloud-agent; the admin UI shows the device owner and a fresh sync.
8. iOS: `./zebrunner.sh mdm supervise <devices>` of mcloud-agent erases, supervises and enrolls the devices (a window agreed with the users; `MDM_WIFI_SSID` of the hosts).
9. The presets (the delay of the updates, no factory reset, the factory reset protection with `MDM_ANDROID_FRP_ACCOUNTS`, ...).
10. The backups: the volumes of MySQL, PostgreSQL and `/data` of mcloud-mdm (its SCEP CA: without it every iOS device enrolls again).

## Admin UI

Three tabs: iOS, Android and Server (`#ios`, `#android`, `#server` in the URL).

- iOS and Android: the devices with their model, node and location (STF), state, user (STF: free, in use, disconnected), set and the settings on; a filter, the node and the location (R1 selects R1_A1, R1_B2, ...), All, None, Invert, Problems (not managed, left MDM, waiting for sync, the [health](#health) of Android), Free, Differ from their set. The checked devices are the targets of every action, a click on a device shows its details (Android: its log).
  - Settings: every preset On, Off or "-" (left as it is), with the counts of the selected devices; Apply runs the chosen ones on the selected devices.
  - Commands: every MDM command of iOS of Apple (a hint: what it does, what it needs, its result on a supervised iPhone XR with iOS 18.7.11; `{"$data": "<base64>"}` is data, filled from a file) and every push command of the Android agent; Send runs it on the selected devices, Add to the set puts it into Settings; iOS: Push (wake up).
  - Saved sets: the settings and the commands of Settings saved under a name per platform (kept in `state.json`; a password is never stored: the UI asks for it, a job without it fails that action). Apply runs a set on the selected devices; Assign makes it the set of the selected devices: the table shows the devices whose settings differ from their set, Fix applies the settings of the set to them. The default set of a platform is assigned and applied to every new device (iOS: a new enrollment; Android: a device new to Headwind MDM); a device enrolled again gets its own set.
  - Jobs: every Apply and Send is a job (`POST /api/jobs`, `GET /api/jobs`, `POST /api/jobs/cancel`): the devices in parallel (8 at a time), the actions of a device one by one, a failed action does not stop the next ones; ok, queued (iOS: the device takes the command when it connects), error, skipped, cancelled; the report of every iOS command. Options: a start time, free devices only (each device waits until nobody uses it in STF, checked every 30 s) and the end of the window (the devices still busy then are skipped). In memory, the last 50: a restart of mcloud-mdm drops the jobs that did not finish.
  - Schedules: a job with "repeat" (every day, every week) from its start, e.g. a nightly reboot on the free devices (`GET /api/schedules`, `POST /api/schedules`, `POST /api/schedules/delete`; kept in `state.json`, their secrets never). A run is due at its time; one missed by more than 10 minutes (or than its window) while mcloud-mdm was down is skipped, not run later in the day. The Jobs tab lists them with their next and last runs.
  - The commands sent with their reports (iOS; `Cleared`: never delivered, NanoMDM clears the queue of a device that enrolls again) or their delivery (Android), the check-in events (iOS) or the device log (Android).
- Server: the upload of the APNs push certificate and its key, the console of the API of NanoHUB with the DDM declarations (configurations, activations, sets, status) and NanoCMD, the manual enrollment of an Android serial.
- The names of the devices come from their hosts (`/mdm/enroll?udid=<udid>&name=<name>`, Android: the enrollment), else from STF; the iPhones show their marketing names; the unlock token of `ClearPasscode` is kept and never shown.

## Ready profiles

| Preset | Payload | Checked on iOS 18.7.11 |
| --- | --- | --- |
| `swupdate-delay` | `forceDelayedSoftwareUpdates`, `enforcedSoftwareUpdateDelay: 90` | iOS 18.7.12 hidden (the DDM deferral did not hide it) |
| `bluetooth-off` | `Settings` Bluetooth off, then `allowBluetoothModification: false` | restriction active |
| `airdrop-off` | `allowAirDrop: false` | restriction active |
| `erase-off` | `allowEraseContentAndSettings: false`, `allowUIConfigurationProfileInstallation: false` | |
| `wifi-allowed-only` | `com.apple.wifi.managed` + `forceWiFiToAllowedNetworksOnly`, `forceWiFiPowerOn` (the parameter `power`: `locked`, the default, or `user` without it) | with a WPA3 network: `WPA3` joins, the switch locked (`user`: free), only that network listed; `Any`, `WPA2`, `WPA`: no network at all; the SSID and the password are typed in the UI, not stored |

`wifi-allowed-only` keeps the devices on the networks of the profiles: `forceWiFiToAllowedNetworksOnly`. Its parameter `power`, a list in the admin UI:

- `locked` (the default; a saved set without it too): `forceWiFiPowerOn`, Wi-Fi cannot be turned off and MDM keeps its connection;
- `user`: the user can turn Wi-Fi off, e.g. for the offline tests of an app. While Wi-Fi is off MDM cannot reach the device (its commands wait in the queue until it connects again); a USB device stays in STF and WDA.

Its parameter `encryption` is the security of the network, required (`WPA3`, `WPA2`, `WPA`, `None`, `Any`): iOS matches the network of the profile with the network it sees by it. `Any` does not match a WPA3-only network (SAE): the device leaves the network it is on, lists no network at all and cannot reach MDM. A wrong SSID, password or encryption does the same; only the agent of the host of the device recovers it over USB (removes the MDM profile, iOS removes every MDM profile with it, joins the network and enrolls again). Check the preset on one device first.

The profile keeps its identifier with both values: applying the preset with the other value replaces the installed profile.

## Limitations

- The file storage of NanoHUB loses the head of a command queue when a command is enqueued while the device acknowledges the last one (no lock in the kv queue of NanoMDM): use MySQL.
- `UserList`, `LogOutUser`, `DeleteUser`, `UserConfigured` are Shared iPad only, the enhanced log collection iOS 27+.
- The deferral of `com.apple.configuration.softwareupdate.settings` did not hide an 8 day old update on iOS 18.7.11; the restriction profile does, until iOS 26.

## Exit codes and health

- `0`: an invalid configuration, every invalid variable is logged (a restart does not fix it).
- `1`: a listener failed or the data directory is not writable.
- The healthcheck is the program: `mcloud-mdm -healthcheck` asks `/healthz` of the device listener, every 20 s (timeout 5 s, 3 retries, start period 10 s); `mcloud-mdm -version` prints the version.

## Development

| Target | What it checks |
| --- | --- |
| `make lint` | `tests/lint.sh`: the shared linters, gofmt, go vet, go mod tidy |
| `make test` | `go test -race ./...`: SCEP (one-time challenges, renewal), the profiles, the state, the admin API, the webhook, Android (a fake Headwind MDM) and `android/hmdm-entrypoint.sh` (the context it writes, the checked downloads with a fake wget) |
| `make docker` | `tests/image_test.sh`: the image, its configuration, exit codes, startup, both listeners and the CA kept in the volume |
| `make agent` | builds the Android agent `bin/mcloud-mdm-agent.apk` with the signing key of `AGENT_KEYSTORE` and `AGENT_KEYSTORE_PASSWORD` (not part of `make check`) |
| `make android-e2e` | `tests/android_e2e.sh`: the agent of `bin/` (`make agent` with a test key) on the adb device of the machine, an emulator, never a device of a farm: Headwind MDM, mcloud-mdm and nginx with a pinned certificate in docker; the enrollment with the secret of the device, a signed command, the shared secret refused, the release (not part of `make check`; CI: `android-e2e.yml` on an Android 14 emulator for the changes of the Android part) |
| `make check` | `make lint`, `make test` and `make docker`, every one of them, as CI; fails when one failed |

`make build`, `make push` and `make binary` build the image and the program, `make release VERSION=<version>` opens the pull request of a release into `main`, see [Build](#build).

CI (`.github/workflows/ci.yml`) runs on pushes, pull requests and merge groups of `develop` and `main`, on the tags of the releases and by hand: the jobs `lint` (the reusable workflow of mcloud-conventions), `private-values` (no value of a real farm, CONVENTIONS.md#private-values), `tests` (`make test`) and `docker` (`make docker`), then `publish` (the image, see [Build](#build)) and, for a tag, `release`; `.github/workflows/android-e2e.yml` runs `make android-e2e` for the pull requests that change the Android part and by hand. The jobs of the tests of CI (`tests`, `docker` and `android-e2e`) skip their steps on the code that passed them before, e.g. after a change of the documentation only (the patterns of `.github/tested-tree-ignore`, README.md#the-tested-trees of mcloud-conventions). A pull request is merged through the merge queue of `develop`: `gh pr merge <number>`, without `--delete-branch`; the group tests the merge with the latest `develop` once, and its push skips the tests (README.md#the-merge-queue of mcloud-conventions).

Dependabot (`.github/dependabot.yml`) opens one pull request a week per ecosystem (a group of its updates; the security updates stay one pull request each): the GitHub Actions, the images of the `Dockerfile` (`docker`) and the Go modules (`gomod`); the shared linters of `tests/requirements-lint.txt` are updated in mcloud-conventions.

The conventions of the style, the formatting and the tooling of this repository are in [CONVENTIONS.md](CONVENTIONS.md), the same in all the MCloud repositories.

## Support

[Zebrunner](https://zebrunner.com/) - open an issue in this repository.

## License

[Apache License 2.0](LICENSE)

# Zebrunner MCloud MDM

- The device identities by SCEP with a one-time challenge per enrollment profile.
- The enrollment profiles of supervised iOS devices, installed by the agent of the device host, next to [NanoHUB](https://github.com/micromdm/nanohub), the Apple MDM server.
- Android: the device owner agent driven through [Headwind MDM](https://github.com/h-mdm/hmdm-server), set over adb without a factory reset.
- The admin UI of the MDM commands, the ready profiles and the DDM declarations. The admin listener sends any command to any device: it is never published without the authentication of MCloud.

The image is a part of [Zebrunner MCloud](https://github.com/zebrunner/mcloud), the device farm of [Zebrunner](https://zebrunner.com/): the MDM of the head of the farm, deployed by [Zebrunner MCloud](https://github.com/zebrunner/mcloud) (`TAG_MDM`).

The source code, the documentation and the issues: [zebrunner/mcloud-mdm](https://github.com/zebrunner/mcloud-mdm). The license: [Apache License 2.0](https://github.com/zebrunner/mcloud-mdm/blob/develop/LICENSE).

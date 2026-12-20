# [1.3.0](https://github.com/databk/rustdesk-server/compare/1.2.0...1.3.0) (2026-12-20)


### Features

* **build:** support downstream packaging with offline builds ([#85](https://github.com/databk/rustdesk-server/issues/85)) ([863462b](https://github.com/databk/rustdesk-server/commit/863462b74d5f4cf9750b574b7873cc01401653ab))


### Reverts

* Revert "build: support downstream packaging with offline builds (#83)" (#84) ([775259f](https://github.com/databk/rustdesk-server/commit/775259fcbf24e8c45f00dd64cb30d18184e6965b)), closes [#83](https://github.com/databk/rustdesk-server/issues/83) [#84](https://github.com/databk/rustdesk-server/issues/84)



# [1.2.0](https://github.com/databk/rustdesk-server/compare/1.1.1...1.2.0) (2026-12-10)


### Bug Fixes

* **hbbs:** retain tcp_punch sinks for WebRTC trickle ICE forwarding ([#82](https://github.com/databk/rustdesk-server/issues/82)) ([81940ae](https://github.com/databk/rustdesk-server/commit/81940ae52df22d2ddb242aca59ae753d3430c59e))


### Features

* **relay-control:** heartbeat stats, command acks, reconnect event replay ([#77](https://github.com/databk/rustdesk-server/issues/77)) ([68719cc](https://github.com/databk/rustdesk-server/commit/68719ccdc9677414441594da3785e79ce63e0dcd)), closes [#76](https://github.com/databk/rustdesk-server/issues/76) [#1](https://github.com/databk/rustdesk-server/issues/1) [#9](https://github.com/databk/rustdesk-server/issues/9) [#15](https://github.com/databk/rustdesk-server/issues/15) [#76](https://github.com/databk/rustdesk-server/issues/76)
* **relay-control:** switch control channel from JSON to protobuf ([#78](https://github.com/databk/rustdesk-server/issues/78)) ([793c2f2](https://github.com/databk/rustdesk-server/commit/793c2f2786d1fbd4cb9cb36826e347b880ce267c)), closes [#76](https://github.com/databk/rustdesk-server/issues/76)



## [1.1.1](https://github.com/databk/rustdesk-server/compare/1.1.0...1.1.1) (2026-10-25)


### Bug Fixes

* **ci:** replace broken docker-manifest-action with buildx imagetools ([#68](https://github.com/databk/rustdesk-server/issues/68)) ([5f61b04](https://github.com/databk/rustdesk-server/commit/5f61b04ebc10c5237daa186b3e2c6b8432313286))
* **hbbr:** normalize and validate management control URLs ([#73](https://github.com/databk/rustdesk-server/issues/73)) ([cd8538e](https://github.com/databk/rustdesk-server/commit/cd8538e8289d9b15db321a7e308012b521841dbf))
* **hbbr:** reject port 0 and empty port in control URL validation ([#75](https://github.com/databk/rustdesk-server/issues/75)) ([9a74649](https://github.com/databk/rustdesk-server/commit/9a74649bf85932c877fa8591c7d9fe5825e63af3)), closes [databk/rustdesk-server#73](https://github.com/databk/rustdesk-server/issues/73)



# [1.1.0](https://github.com/databk/rustdesk-server/compare/1.0.1...1.1.0) (2026-10-18)


### Bug Fixes

* add missing protobuf::Message and log imports after module split ([#39](https://github.com/databk/rustdesk-server/issues/39)) ([11c6802](https://github.com/databk/rustdesk-server/commit/11c680256b96cafee1b372ea7c73955b6c62e1fa)), closes [#38](https://github.com/databk/rustdesk-server/issues/38)
* **rendezvous:** support change-id pre-check for RegisterPk with empty pk ([#31](https://github.com/databk/rustdesk-server/issues/31)) ([4f9b845](https://github.com/databk/rustdesk-server/commit/4f9b845d7d880d6c33acacf4924bbf70b81d47a5))


### Features

* expose private management APIs for hbbs and hbbr ([#52](https://github.com/databk/rustdesk-server/issues/52)) ([c6c3929](https://github.com/databk/rustdesk-server/commit/c6c392941c863cd4d6ecfff949bb02116ffd98f3))
* forward WebRTC SDP and ICE candidates through rendezvous server ([#53](https://github.com/databk/rustdesk-server/issues/53)) ([07058e9](https://github.com/databk/rustdesk-server/commit/07058e9c64673f3657815008057984069010238c))
* **management:** add DELETE /v1/peers/:id to release a device id ([#66](https://github.com/databk/rustdesk-server/issues/66)) ([1295a8a](https://github.com/databk/rustdesk-server/commit/1295a8aa80965c0cf33f68fd9914aec6cef3fdaf))
* **management:** dynamic config updates, pending-restart reporting and in-memory logs ([#58](https://github.com/databk/rustdesk-server/issues/58)) ([5a86aba](https://github.com/databk/rustdesk-server/commit/5a86aba8c637bfd353b845ba319d13e25754c688))
* **management:** relay control channel, relay aggregation and SSE events ([#59](https://github.com/databk/rustdesk-server/issues/59)) ([5c843df](https://github.com/databk/rustdesk-server/commit/5c843dfcb5b2c952fdd352ce65959d29008f202a))
* **server:** support bind address, fix reg-timeout i32 overflow, refactor arg parsing ([#32](https://github.com/databk/rustdesk-server/issues/32)) ([0c03f64](https://github.com/databk/rustdesk-server/commit/0c03f647b45495ce3b870497585b7ccaedd393d2)), closes [#676](https://github.com/databk/rustdesk-server/issues/676) [#634](https://github.com/databk/rustdesk-server/issues/634) [#676](https://github.com/databk/rustdesk-server/issues/676)



## [1.0.1](https://github.com/databk/rustdesk-server/compare/1.0.0...1.0.1) (2026-08-14)


### Bug Fixes

* **rendezvous:** preserve peer port and handle WS heartbeat behind reverse proxy ([#27](https://github.com/databk/rustdesk-server/issues/27)) ([5da9290](https://github.com/databk/rustdesk-server/commit/5da9290c6c278573b59b1880bdc6fb4c7db90379)), closes [#26](https://github.com/databk/rustdesk-server/issues/26)




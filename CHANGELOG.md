# [1.1.0](https://github.com/flatcar/gentoo-security-tool/compare/v1.0.0...v1.1.0) (2026-12-17)

### Features

* **sync:** reuse fresh local advisory sources ([#5](https://github.com/flatcar/gentoo-security-tool/issues/5)) ([7d2b484](https://github.com/flatcar/gentoo-security-tool/commit/7d2b4842701a89a638711283eecc3bf3c439f173))

# 1.0.0 (2026-12-11)

### Bug Fixes

* **bugzilla:** bypass environment proxies for loopback hosts ([8a468df](https://github.com/flatcar/gentoo-security-tool/commit/8a468dfa9fb75e5ed81bbe1d85255dd0faad583d))
* **bugzilla:** reject an empty snapshot path before searching ([22b8a5a](https://github.com/flatcar/gentoo-security-tool/commit/22b8a5a12ea9dead9e8ea90e0c039867e5eba55c))
* **bugzilla:** zero-pad snapshot years below 1000 ([ec3d621](https://github.com/flatcar/gentoo-security-tool/commit/ec3d6212f66add2bae88306218d3627d47551fae))
* **ci:** handle colored CLI output in tests ([#2](https://github.com/flatcar/gentoo-security-tool/issues/2)) ([f84c8be](https://github.com/flatcar/gentoo-security-tool/commit/f84c8be80b0e1ecf533542c57b6c1ee4a71a3956)), references [flatcar/safe-settings-admin#36](https://github.com/flatcar/safe-settings-admin/issues/36)
* **deps:** require rich-click 1.8.6 or later ([62364e4](https://github.com/flatcar/gentoo-security-tool/commit/62364e413e0e0f0ef951fc1a0b15fd721f394b16))
* **glsa:** pin git to the mirror so sync can't reset an enclosing repository ([51e5225](https://github.com/flatcar/gentoo-security-tool/commit/51e5225f5b51418491666eac48fd4a3fdd6c0090))
* **glsa:** stop git when a sync is interrupted ([64e804d](https://github.com/flatcar/gentoo-security-tool/commit/64e804d7be536593a93eb4bf76f2692f6f31e483))
* **glsa:** stop timed-out git gracefully ([2e8c6e0](https://github.com/flatcar/gentoo-security-tool/commit/2e8c6e0075ec409ca7868abd24da82d67b20b1ac))
* **release:** commit the uv.lock version bump ([ae63ef8](https://github.com/flatcar/gentoo-security-tool/commit/ae63ef8a16699da68c3dd8b1240622b9dc9c77c8))
* **release:** treat type! PR titles as breaking changes ([39bb2d7](https://github.com/flatcar/gentoo-security-tool/commit/39bb2d7b907f01e61cd0b47fbacd43a4c3b0417f))
* ship a py.typed marker so library users get the type hints ([ee0d2f4](https://github.com/flatcar/gentoo-security-tool/commit/ee0d2f4ec64e27c7ce23105a18bb782ebab1a6b6))
* **versions:** reject non-ASCII and multi-line versions ([77dbc56](https://github.com/flatcar/gentoo-security-tool/commit/77dbc56f0bee60a118ee2c3671c04384717909f5))

### Features

* add GLSA and Bugzilla sources ([39cd5f2](https://github.com/flatcar/gentoo-security-tool/commit/39cd5f261aa63c38acc408d64ca507398abd5932)), references [flatcar/vex-automation#30](https://github.com/flatcar/vex-automation/issues/30)

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

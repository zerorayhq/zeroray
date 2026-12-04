# Website demo videos

Two short videos for the website, recorded from a real ZeroRay installation:

| Video | Shows |
| --- | --- |
| `walkthrough` | Helm install, the admin UI, publishing a web application, a policy, the portal, SSH in the browser, sessions, audit log and recordings |
| `weather` | One policy combining group, browser, time window and a webhook to an outside system (a weather service): sunshine lets Bob in, Safari does not, and rain ends his session through a pushed verdict |

## How they are made

`.github/workflows/website-demo.yml` installs ZeroRay on a fresh k3d cluster (`deploy/ci/k3d-install.sh`), starts the
example webhook in [`weather-webhook/`](weather-webhook/), and runs [`record/record.mjs`](record/record.mjs), which
drives Chromium and WebKit with Playwright and records each scene. [`record/assemble.sh`](record/assemble.sh) joins the
scenes into MP4 and WebM files, uploaded as the `demo-videos` artifact. Start it by adding the label `record-demo` to
a pull request, or from the Actions tab.

Sign-ins go through the feature tour's untraced helper, so no identity provider page, password or one-time code is
ever recorded. Setup that the videos do not show (policies, the weather endpoint) goes through the Admin API.

The weather in the `weather` video comes from a local file (`WEATHER_FILE`) so that the change from sun to rain can
be shown on cue; everything else, including the verdict push and the ended session, is the real product. The
video says so in its captions.

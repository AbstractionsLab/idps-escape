# 2.2.2 (2026-11-30)

- **Upgrading from 2.2.1**: redeploy the `suspicious_login` and `geoip_detection` decoders together with the `manager-enrichment` scripts (`custom-radar-enrich`, `custom-radar-web-enrich`, `enrichment.py`, `web_enrichment.py`). The new decoders require the `origin_agent_id` / `origin_agent_name` fields the new scripts append; with only one side updated, enriched lines stop decoding and rules 210013, 210014, 210020–210022 and 100900–100903 stop firing without an error.
- **RADAR new rule 210014 (failed-login burst on non-existent user names)**:
  - Level 8, at least 5 failed SSH logins within 60 seconds for user names that do not exist on the endpoint, from the same endpoint (stock rule 5710, same `radar_origin_agent_id`). The user names may differ, so the case capturing the use of different usernames is caught too.
  - Only the enriched copies of the `Failed … for invalid user` lines are counted; the raw lines and sshd's other "invalid user" lines carry no origin agent and are ignored, so each failed password counts once.
  - Bound to the active response, listed under `suspicious_login` `signature.rule_ids` in `ar.yaml`, and scored with likelihood 0.6 like 210013.
  - New `invalid_burst` case in the `suspicious_login` simulation script, which expects 210014.
  - Documented in the rules reference, SRS-051, SRS-059, SWD-026, SWD-034, SWD-039, LARC-035, TST-042, TST-046, the scenario manual and the extensibility guide.
- **RADAR fix: active response targets the endpoint that produced the event** (`suspicious_login`, `geoip_detection`):
  - Enriched SSH and web lines are read back on the manager (agent `000`), so actions used to be sent to the manager. The enrichment now records the originating agent in the line, and `radar_ar.py` uses it for the effective agent, the context query, the mitigation target, the email and the Flowintel case. The tag is only trusted on alerts from agent `000`.
  - If the endpoint's agent id cannot be resolved, no mitigation is sent; it no longer falls back to the alert's agent when that is a different host.
  - Agent lookup by name requires an exact match (`web01` no longer resolves to `web011`).
  - Documented in SRS-051, SRS-055, HARC-014, LARC-025, LARC-026, LARC-028, LARC-035, SWD-027, TST-080 and the extensibility guide.

# 2.2.1 (2026-11-26)

- Update product presentation website with interactive feature simulation widgets
- Add interactive product presentation slide deck

# 2.2.0 (2026-11-23)

- **Upgrading from 2.1.0**:
  - SONAR:
    - Retrain every model. Earlier models are refused (pickled `.pkl` files, old feature schema), and models trained on too few time buckets were never actually trained (see *SONAR training*). Models now live in `sonar/models/<name>/`; the resource-monitoring model is now `linux_resource_monitoring`.
    - Anomalies now go to the Wazuh manager by default. Install the rules (`sonar wazuh install-rules`) and either the `<localfile>` block or an `event:ingest` API user, or keep the previous behaviour with `output.sinks: [index]` (or `[datastream]`). `debug.enabled: true` no longer writes to the indexer.
    - In scenarios, remove `fill_with_synthetic` and `synthetic_*` keys and revisit any `threshold` (it now applies to the 0–1 severity). Scenarios copied from the bundled ones keep their old detection settings; copy the calibrated values or calibrate on your own labelled data.
    - Scenario-relative `debug.data_dir` values must be relative to the scenario file. Without `shipping.scenario_id`, data streams and watermark files are named after the model; set it to keep an existing stream. `model_path` in configuration files is deprecated (still read).
    - Keep `output.state_dir` (default `sonar/models/state/`, inside the models volume of `sonar.sh`) on persistent storage.
    - The indexer user needs permission to create and delete point-in-time searches on the alert indices (Wazuh's `admin` has it). With `verify_ssl` set to `true` or a CA path, the host in `base_url` must match the indexer certificate.
    - One-shot detection exits with 2 when it had too little data to score anything.
  - RADAR: see the **Behaviour changes** under *RADAR signature and anomaly fusion* and *RADAR off-hours activity detection*.
- **RADAR Linux resource utilization scenario**:
  - New scenario detecting anomalous CPU and memory usage on Linux endpoints: collector, decoder, rules, detector, monitor and active response, with a simulation script, an ingest script that seeds detector history, tests and test specifications.
  - AD trigger rules now attach through the `radar_ad_received` group that every AD catch-all rule carries, so several AD scenarios can be deployed on one manager (Wazuh only follows the first catch-all loaded).
- **RADAR agent-side refactoring (`radar-agent` folder)**:
  - Everything installed on monitored endpoints (bootstrap and uninstall scripts, active response scripts, metric collectors, Wazuh repository file) now lives in `radar/radar-agent/`. The bootstrap script no longer embeds them; the folder is copied to each endpoint and the scripts run from inside it.
  - Active response scripts are versioned and selected in `radar-agent/ar-scripts.yaml`, so a version can be switched without re-running the bootstrap. Every endpoint receives all of them, so actions bound to a scenario in the GUI work on any enrolled endpoint.
  - The GUI's mitigation list is read from `ar-scripts.yaml`; unknown mitigations are rejected on save.
  - Fixed scenarios showing as "not deployed" after the stack was stopped and started again.
  - Fixed re-running the bootstrap after an uninstall failing with "Duplicate agent name" and the agent losing its groups.
- **RADAR signature and anomaly fusion**:
  - `radar_ar.py` can combine a scenario's signature and anomaly alerts for the same entity (`fusion:` in `ar.yaml`, opt-in per scenario, enabled for `suspicious_login`). Each alert takes the term it cannot carry itself from the strongest alert of the other kind within `window_minutes`, discounted by the time gap. Nothing waits for a counterpart, and mitigation targets still come only from the alert being decided. The match is reported in the email and the Flowintel case.
  - The anomaly monitor reports up to `monitor_max_entities` (default 5) anomalous entities per run instead of only the top one, each with its own data window. Old and new monitor and webhook versions accept each other's format. `monitor.py` now updates a deployed monitor whenever its payload changed.
  - Added `inject_ad_alert.py` to the test framework, to test fusion without a trained baseline.
  - **Behaviour changes**: `suspicious_login` `tier2_max` is 0.55 (was 0.66). A signature alert alone still never exceeds 0.468, so its tier is unchanged; T3 (`lock_user_linux.sh`) is now reached when a signature alert is combined with an off-hours alert. `geoip_detection` has no CTI source, so its CTI weight moves to the signature (`w_sig` 1.0, `w_cti` 0.0): rules 100900, 100901 and 100903 now reach T2 and run `firewall-drop`.
- **RADAR off-hours activity detection (`suspicious_login`)**:
  - Working hours are declared per schedule group in `scenarios.suspicious_login.off_hours` (time zone, workdays, start and end, overnight shifts). A new ingest pipeline, `radar-off-hours`, marks each archived event of a listed user as in or out of hours. Unlisted users are skipped unless `default_group` is set; `ignore_users` excludes accounts.
  - Each group picks a mode: **rule mode** (rule 210041) reports the start of each user's off-hours burst once; **model mode** (rule 210040) runs a per-user detector on the count of off-hours events. Both are the scenario's anomaly side and are fused with signature alerts; DECIPHER is asked about the alert's user.
  - Managed with `off_hours.py` (`validate`, `deploy`, `backfill`, `monitors`, `summary`, `dry-run`, `status`, `undeploy`). See [Off-hours activity](docs/manual/radar_docs/radar-scenarios/off-hours-activity.md).
  - Fixed the `suspicious_login` ingest script, which crashed on missing imports and dated the post-midnight part of night shifts to the day before. It now writes to `wazuh-archives-4.x-YYYY.MM.DD` (was `wazuh-archives-YYYY.MM.DD`), so Wazuh's index template maps its fields.
  - Fixed the suspicious-login simulation for the burst and composite cases.
  - **Behaviour changes**: the time-of-day detector (`SUSPICIOUS_LOGIN_DETECTOR`) and the unused `off_hour_login` scenario are removed; redeploying stops those detectors and disables their monitors, and `off_hour_login` no longer appears in the GUI. `run-radar.sh suspicious_login` now runs `off_hours.py` instead of `detector.py`/`monitor.py`.
- **RADAR risk engine fixes**:
  - `lock_user_linux.sh` now targets only the users named in the alert. It used to target every user in the agent's logs in the context window, so a bystander (for example an admin who ran `sudo` in that minute) could be locked.
  - `suspicious_login` now sends DECIPHER the user named in the alert instead of the alphabetically first user in the agent's recent logs (falling back to the old behaviour when the alert names no user). This can change the CTI score on hosts with several users.
  - Alerts whose rule ID is in both `ad.rule_ids` and `signature.rule_ids` (`hybrid`) now get their anomaly score, as SWD-027 specifies. They used to be scored as if the detector had reported nothing.
  - Anomaly alerts no longer get a signature term from a scalar `signature_likelihood`. The shipped AD scenarios set it to 0.0, so their scores are unchanged.
  - Removed the always-empty "Threshold" line from the alert email.
  - Documented the reachable tiers per scenario, what each alert contributes and what the `delta_*_minutes` windows do.
- **SONAR training**:
  - SONAR no longer saves models that were never trained. With too few time buckets, the MVAD library finished training without a single update and SONAR saved the random network; this affected the default configuration and several bundled scenarios. SONAR now refuses to train when the model would not learn, exits with status 1 and states how many buckets are needed. It warns when training performs fewer than `min_gradient_steps` updates (default 500).
  - Model files record how they were trained (effective parameters, gradient steps, library threshold and versions).
  - Unknown keys in `extra_params` are rejected with a suggestion (`learning_rate` → `lr`); unknown keys elsewhere in scenario and config files now log a warning.
  - Concurrent trainings no longer overwrite each other's checkpoints.
  - Feature schema 2: alert counts and category columns are per-bucket counts instead of averages (one failed login and two hundred used to produce identical rows), buckets without alerts are kept on a regular time grid, and numeric fields are averaged only over the alerts that carry them. New `numeric_fill` (`zero` or `ffill`) and `count_transform` (`none` or `log1p`); `derived_features` accepts a list of names.
  - The categorical vocabulary is fitted at training and stored in the model; detection counts unseen values in `<field>__other` instead of silently dropping them. Detection uses the feature settings stored in the model, and a column mismatch is an error instead of being zero-filled.
  - The bundled scenarios and `default_config.yaml` are resized to train properly. `min_samples`, which never had an effect, is removed.
- **SONAR detection**:
  - `lookback_minutes` is now the period to score: every complete bucket in it gets a verdict, and SONAR fetches the earlier context the model needs. Before, only the last `lookback − sliding_window` buckets were scored, so attacks early in the window could be missed.
  - `detection.threshold` is now a minimum severity between 0 and 1 instead of a bound on the raw score, which could suppress anomalies confined to a few features. The default is MVAD's own decision.
  - Anomaly documents: `anomaly_score` is the severity and `mvad_score` the raw score; new `model_name`; each contributor carries its value. Plain `sonar detect` now writes the same fields as scenario runs.
  - Removed synthetic fill (`--fill-with-synthetic` and related options): it wrote fabricated alerts into the live `wazuh-alerts-*` indices and trained on them.
  - Alert searches now return every matching alert. Before, at most 10,000 alerts were returned in no particular order, so a large training lookback silently trained on an arbitrary subset. New `wazuh.max_alerts` (default 2,000,000) bounds memory; a capped search keeps the most recent alerts and warns. Only the fields the features use are fetched.
  - Every indexer request has a timeout (`wazuh.timeout_seconds`, default 30). Alert search, the anomalies index and data-stream shipping share one OpenSearch client, so a CA bundle in `wazuh.verify_ssl` now also applies to shipping (shipping to an indexer with a self-signed certificate used to always fail).
- **SONAR delivery and Wazuh integration**:
  - Each anomalous bucket is delivered once per scenario. Before, every realtime poll re-indexed every anomaly in its window, so one anomaly in a 24-hour window was stored about 288 times. A per-scenario watermark in `output.state_dir` survives restarts, and each anomaly has a stable `anomaly_id`.
  - A run whose anomalies were not all delivered exits with 1 (it exited with 0) and leaves them to the next run. Realtime mode retries failed polls with backoff and exits after `detection.max_consecutive_failures` (default 5); polls run once per bucket, `detection.ingest_delay_seconds` (default 60) after it ends.
  - SONAR now reports anomalies to the Wazuh manager, which raises them as Wazuh alerts (rules 100500–100503 in `sonar/wazuh/rules/sonar_rules.xml`), so rules, integrations and active responses can act on them. SONAR runs on the manager host (`file` transport) or on a dedicated host (`api` transport, with a user allowed only `event:ingest`); no Wazuh agent is needed.
  - The SONAR event carries `anomaly_grade` and `anomaly_confidence`, so a RADAR scenario can map SONAR rules in `ar.yaml` without code changes (mitigations must stay off). Severity bands (`output.wazuh.severity_medium`/`severity_high`) select the rule.
  - Outputs are sinks: `output.sinks` (default `[wazuh]`; also `datastream`, `index`, `jsonl`, `stdout`), with an explicit `output.fallback`. Each sink keeps its own watermark; a run fails only when every sink failed. Alert searches exclude SONAR's own alerts.
  - `--debug` prints the SONAR events on stdout and `--dry-run` writes them to `<payload_dir>/anomalies.jsonl`; neither writes to the indexer.
  - The data stream's ISM rollover and retention policy (`shipping.rollover_days`, `shipping.retention_days`) is now actually installed and attached.
- **SONAR packaging and security**:
  - SONAR no longer depends on the directory it is started from. Relative paths are relative to the file that sets them; unset paths default to the SONAR home (`$SONAR_HOME`, else `sonar/` in a source checkout, else `~/.sonar`). Every command uses `<models_dir>/<model_name>/`, and a scenario without `model_name` uses its name, so separate `train` and `detect` runs find the same model.
  - Model files no longer use pickle, which runs code when loaded.
  - The wheel ships the example scenarios, their debug data and the Wazuh files, and its `sonar` extra declares SONAR's dependencies (`pip install "idps_escape-<version>-py3-none-any.whl[sonar]"`). The package excludes `adbox/assets/secrets/`, `.env` files, local models and payloads.
  - The SONAR Docker image no longer contains the whole repository: `COPY .` used to bake in `adbox/assets/secrets/`, any `.env` file, RADAR, the docs and ADBox's models. It now copies only what SONAR needs, installs only the `main` and `sonar` dependency groups, and uses the `sonar` command as entry point. The image tag is now `sonar:v0.8`.
- **SONAR detectors and evaluation**:
  - The detector is pluggable (`training.backend`): `mvad` (unchanged, still the default), `ewma` (an EWMA-smoothed robust z-score per feature) and `pca` (probabilistic PCA over short windows, sensitive to correlations between features). Both new backends need only NumPy and train in seconds or less.
  - New `sonar evaluate`: trains a scenario on a training file and scores labelled test data (event-level precision, recall and F1, detection delay, false alarms per day). With a validation split it calibrates `threshold` and `min_consecutive` and reports the test precision as the scenario's `anomaly_confidence`. `--detections` scores another detector's results the same way. The data generators write labelled splits with `--evaluation`.
  - New packaged scenario `radar_linux_resource_utilization`, which reads the events of RADAR's `linux_resource_utilization` collector with RADAR's four features. `--agent NAME` trains and runs one model per host, like RADAR's per-entity detector. New `sonar export` writes a live window's alerts, labels and RADAR detector results, so `sonar evaluate` can score SONAR and RADAR on the same data.
  - The bundled scenarios ship `threshold`, `min_consecutive` and `anomaly_confidence` calibrated on synthetic data from SONAR's own generators. These results are preliminary (4 to 12 attacks per test split, same generator as the training data) and do not rank the detectors on real traffic; a comparison on labelled lab data, including RADAR's RCF detectors, remains future work. Until then SONAR stays in this repository (`DEC-2026-11-19-sonar-extraction-gate`) and `mvad` stays the default (`DEC-2026-11-20-sonar-pca-backend`).
  - Added end-to-end tests with the real MVAD library (marked `slow`).
- **Specifications and documentation**:
  - Every Doorstop item in `docs/specs/` was checked against the v2.2.0 code. Items describing removed parts were rewritten around their successors: Ansible deployment (now `radar_deploy` and the GUI), the endpoint `radar-helper` (now manager-side enrichment), a separate risk engine (now `radar_ar.py` and `ar.yaml`) and the MVAD-only SONAR design.
  - Specified but unimplemented features (DLP, DDoS, C2 beaconing and ransomware scenarios, adversarial-ML defence, ruleset-as-code, inline IPS, RATF evaluation) are kept with `status: planned`. HARC-006 and HARC-008 (deployment modes removed in v2.0.0) are deactivated.
  - Links now go only to the direct parent document; the 43 cross-level and downward links were replaced with `Related:` text.
  - New items: SRS-072 to SRS-090, LARC-032 to LARC-042, SWD-043 to SWD-050, TST-063 to TST-088 and TRP-053 to TRP-073. TST-068 is a lab test still to be executed. Coverage: SRS → design 72 % (was 26 %), SRS → TST 80 % (was 56 %), MRS → SRS 98 % (was 69 %).
  - The 18 non-ADBox image diagrams are now Mermaid code rendered at publish time.
  - Updated the main README, the SONAR manual (including a new RADAR comparison guide and an evaluation guide) and the RADAR scenario pages.


# 2.1.0 (2026-09-26)

- **IP resolution fallback**:
  - Fixed the webhook trigger issue in log volume: reachability of the webhook address is now checked before its notification config is created, falling back to the registered container name if the declared address is unreachable. The same fix applies to all core stack connections (e.g. manager–indexer), not just the webhook.
- **Infrastructure-aware IP resolution**:
  - Adds support for existing Wazuh instances (multi-node and single-node).
  - Connection address resolution falls back to the registered container name when the declared host is unreachable, instead of failing outright.
  - Added the Infrastructure page to the manuals documentation.
- **Active response hardening (security)**:
  - Mitigation targets (usernames, service names, IPs) come from alert fields that anyone able to write a log line can influence, e.g. forged syslog program names or failed logins under a chosen username. Both the manager (`radar_ar.py`) and the agent scripts now validate them before acting.
  - `terminate_service.sh` stops only services listed in the agent's `/var/ossec/etc/radar-terminable-services` (set with the new `bootstrap-agent.sh --allow-service <name>` option) *and* in the scenario's new `terminable_services` list in `ar.yaml`. Both lists start empty, so **no service is stopped until you configure them**. Core services (`wazuh-*`, `sshd`, `auditd`, `systemd-*`, the firewall and syslog) are never stopped, even if listed.
  - `terminate_service.sh` no longer runs `/etc/init.d/<name>` directly, which allowed path traversal (`../../tmp/x`) to run any executable as root. Service names containing `/` or starting with `-` are rejected.
  - `terminate_service.sh` connection kill: it now matches the exact remote address (`ss dst <ip>`) instead of a substring (`10.0.0.1` also matched `10.0.0.10`). It also reads process IDs correctly; before, it silently killed nothing. It never kills PID 1, itself or Wazuh processes, and refuses loopback, `0.*` and broadcast addresses.
  - `terminate_service.sh` no longer repeats the stop/kill when the active response times out (`delete`).
  - `lock_user_linux.sh` unlocks only on `delete`. Before, any command other than `add`, including malformed input, unlocked the account. Usernames must be well-formed and exist on the host. Accounts with UID < 1000 and `nobody` are never locked or unlocked, nor is anything in the optional `/var/ossec/etc/radar-protected-users` or the scenario's new `protected_users` list in `ar.yaml`.
  - Both scripts refuse to act if `jq` is missing, and `bootstrap-agent.sh` now installs `jq` for the `suspicious_login` and `log_volume` groups.
  - The standalone copies in `radar/scenarios/active_responses/` used for manual setup now match the scripts `bootstrap-agent.sh` installs, and a unit test keeps them in sync.
  - Added unit tests for the manager-side target filtering.
  - **Upgrading**: re-run `bootstrap-agent.sh` on existing `suspicious_login`/`log_volume` endpoints (adding `--allow-service` where services should be stoppable), or copy the updated scripts into `/var/ossec/active-response/bin/`, and redeploy `ar.yaml` to the manager.
- **Simulation coverage**:
  - Matched the simulation scripts to actually cover the acceptance criteria in SRS-051 and SRS-055.
  - Updated corresponding unit tests.
- **GUI access control**:
  - The GUI now listens on `127.0.0.1` only, with the debugger off. Reach it from another machine with an SSH tunnel (`ssh -L 5000:127.0.0.1:5000 <user>@<radar-host>`). `RADAR_GUI_HOST`, `RADAR_GUI_PORT` and `RADAR_GUI_DEBUG=1` override the defaults.
  - A login token is printed when the GUI starts; open the printed URL once to log in. `RADAR_GUI_TOKEN` keeps the token across restarts, and `RADAR_GUI_AUTH=off` disables the check behind an authenticating reverse proxy.
  - The sudo password is checked when entered and forgotten after 15 minutes without use. Showing a stored password on the Connectors page now asks for it.
  - Requests from other websites and from unexpected host names are refused. `RADAR_GUI_ALLOWED_HOSTS` adds host names the GUI accepts.
  - The Connectors page no longer sends stored secrets to the browser. Before, only five passwords were withheld, so the webhook shared secret, the dashboard's indexer password and the cluster key were visible to any logged-in session.
  - Changing where a stored password is sent now asks for the sudo password. This covers the indexer URL, the Wazuh API URL, the SMTP host, port and STARTTLS setting, and the webhook URL. Before, a logged-in session could point a connector at another server and press **Test** to receive the password, which the save also passed on to the active response. No prompt appears when you enter a new password in the same save.
  - Adding, editing, removing or promoting an indexer on the Infrastructure page also asks for the sudo password, since the primary indexer's address is where RADAR sends the indexer password.
  - Open the GUI in a browser on your own workstation, through the SSH tunnel, and not in a browser on the RADAR host. Browsers share cookies across ports on the same host, so any local user there could read the login and sudo session cookies.
- **Configuration handling**:
  - `.env` is read as plain data and never executed, by the GUI, the deploy scripts, the active response and the anomaly detector alike. It is written with owner-only permissions.
  - Values entered in the GUI (hosts, container names, ports, URLs, passwords) are validated and can no longer be interpreted as shell commands.
  - `run-radar.sh` passes the needed settings to its containers instead of mounting `.env`.
- **Credentials**:
  - New deployments get unique passwords for the indexer, the dashboard and the Wazuh API, generated on the first build and stored in `.env`. The default demo indexer users are no longer created.
  - New `sudo ./radar.sh rotate-credentials` command replaces the passwords of a running deployment.
  - The build warns when a deployment still uses the default Wazuh passwords.
- **Anomaly detection webhook**:
  - The webhook requires a shared secret (`WEBHOOK_SHARED_SECRET`, generated on the first build), which `run-radar.sh` adds to the OpenSearch notification channel.
  - Alert fields are validated, request size is limited, and the webhook runs under gunicorn. The GUI's ping test no longer writes a test alert.
  - Anomaly alerts are accepted only from the webhook's own log, so a line forged with `logger` on an endpoint no longer triggers a response. The alert's time window is capped to the scenario's `delta_ad_minutes`.
  - `WEBHOOK_BIND_ADDRESS` and `RADAR_MGMT_BIND_ADDRESS` set the host address the webhook, indexer and Wazuh API ports are published on.
  - **Upgrading**: after rebuilding, run `./radar.sh run log_volume` once so the existing notification channel gets the secret.
- **Active response targeting**:
  - IP-based mitigations (`firewall-drop`, `terminate_service.sh`) act only on the source IP of the alert itself, never on addresses found elsewhere in the logs. Without an allowlisted service, `log_volume` tier 3 therefore notifies without mitigating.
  - New `global.never_block` list in `ar.yaml` for addresses that are never blocked (gateways, DNS servers, admin subnets). Loopback, link-local and the manager's own address are always protected.
  - SSH source addresses can no longer be spoofed through the username, for `suspicious_login` and `geoip_detection`.
  - New `trusted_proxies` list for `scanning_detection`: `X-Forwarded-For` is used only for requests coming through a listed proxy.
  - `firewall-drop` now blocks exactly the IP RADAR checked against `never_block`. Before, it blocked the alert's raw `srcip` and ignored the checked IP, so for `scanning_detection` it blocked nothing or an address that was never checked.
- **Manager hardening**:
  - Builds no longer make the manager's mounted directories world-writable. Permissions left by older builds are repaired on the next deployment, or with the new `sudo ./radar.sh repair-permissions` command.
  - The active response now receives only the settings it needs, in a read-only file.
  - Enrollment tokens are revoked from the host when they expire, even if the manager restarts. After a host reboot, the next health check or build revokes an expired token. Token lifetimes must be between 1 and 1440 minutes.
- **Documentation and specifications**:
  - Updated documentations and manuals with the IP resolution fallback and Infrastructure-aware architecture.
  - Added TST for cases supporting the existing Wazuh infrastructure.
  - Reviewed and corrected documentation.
  - Actualized `radar-rules.md`, `ar.yaml` and related documentation (the ossec snippets, and the scenario explanation docs) to match what was verified against the real Wazuh rules and decoders.
  - Added a "Security assumptions and recommendations" section to the README, with the ports to restrict by firewall and the requirement to reach the GUI through an SSH tunnel.
  - Updated the getting started guide, GUI manual, operations, tuning, troubleshooting, anomaly detector reference and log volume pages.

# 2.0.0 (2026-09-01)

- **Documentation restructuring & consolidation**:
  - Reorganized deployment documentation: moved custom deployment guides from `/deployment/` to `/docs/manual/custom_deployments/`
  - Removed legacy Ansible playbooks and deprecated Wazuh installation guides
  - Streamlined and consolidated RADAR operational and user documentation
  - Updated specifications and web assets for improved clarity
  - Cleaned up obsolete CI/CD workflows and deployment scripts
- **Scanning detection scenario**:
  - Updated the scanning-detection rules, agent configuration, and manager snippets according to SRS-066.
  - Reworked scanning simulation and its tests with interactive execution, verification-aware waits.
  - Added DECIPHER integration for DECIPHER CTI score use in RADAR risk score computation and case creation in Flowintel.
- **Manager Enrichment & Architecture**:
  - Enrichment redesign: Moved enrichment logic into the manager; added a new manager-enrichment package (`enrichment.py`, `web_enrichment.py`, `geoip.py`, `state_store.py`) to centralize enrichment processing.
  - Enrichment integration: Enrichment processing is integrated with manager workflows and web endpoints; enrichment responsibilities moved out of previous components.
  - Migrating an existing `suspicious_login`/`geoip_detection` deployment: agents now ship raw `/var/log/auth.log` directly instead of running a per-endpoint enrichment helper/venv/systemd service; set `MAXMIND_LICENSE_KEY` in the manager's `.env`, redeploy the scenario with `sudo ./build-radar.sh suspicious_login`/`geoip_detection`, then re-run `bootstrap-agent.sh` on every existing endpoint (manager and agent updates must land together per endpoint). This also fixes per-user velocity/ASN state previously being tracked separately per endpoint instead of centrally.
- **Manager APIs & Integration**:
  - API redesign: Major API changes and integrator fixes to support the new manager-centric enrichment flow and related operations.
  - Wazuh API client & CLI: Added `wazuh_api` module to provide programmatic and CLI access to manager operations.
- **Deployment & Orchestration**:
  - Manager deployment scripts: Added manager helper scripts under `radar_deploy` (apply-scenario, assign-agent-group, ensure-certs, health, local-agent, mint-token, and helper libs) and top-level `radar.sh` and `bootstrap-agent.sh`.
- **Enrollment authentication & agent management**:
  - Enrollment hardening: Added `manager-harden-enrollment.sh` to secure Wazuh manager enrollment with password protection (`use_password=yes`), purge disabled (`purge=no`), and cluster key management.
  - Enrollment window control: Added `manager-enrollment-window.sh` to manage time-limited enrollment windows via firewall rules (port 1515).
  - Webhook enrollment: Webhook deployment now mints a short-lived registration token when needed, reuses an existing enrollment, persists the agent state, and fails clearly when a token is unavailable.
  - Agent lifecycle management: New scripts for agent operations: `manager-deregister-agent.sh` (deregister agents), `manager-unassign-agent-group.sh` (unassign groups), and `manager-undo-scenario.sh` (undo scenarios and remove associated rules/decoders/lists).
  - Wazuh API enhancements: Improved health checks, scenario operations, and token minting functionality via `wazuh_api` module.
- **RADAR GUI**:
  - Deploy, Infrastructure and Connector pages adapted to support new manager flows and deployment interactions.
  - Each action has a corresponding undo action (deregister agent, undo deployment, unassign agent group).
- **Test specifications & Documentation**:
  - New tests: unit/integration tests were added according to code changes.
  - Specifications: Added spec documents `TST-055.md` through `TST-058.md`.
  - RADAR manuals and specifications: Updated RADAR documentation for the redesign.
- **Ansible / Roles & Cleanup**:
  - Role removals & refactor: Removed Ansible role tasks and playbooks (health_check, wazuh_agent playbooks, multiple wazuh_manager tasks) as part of the redesigned manager workflow.
  - Code cleanup: General duplicates removal, tests fixes, and layer/fix adjustments across the repo.
  - Archived scenarios removal: Removed unmaintained archived scenarios (DDoS detection, GeoIP detection, insider threat) from `radar/archives/` to streamline the codebase.
- **Simulation Changes**:
  - Simulate scenarios: Updated radar simulation scenarios to run standalone on the endpoint without depending on Ansible automation.
- **Log-volume monitoring**:
  - Endpoint collection: `bootstrap-agent.sh --group log_volume` now installs and enables a systemd service/timer that records `/var/log` size every 30 seconds, while the Wazuh agent watches the resulting file.
  - Lifecycle cleanup: `uninstall-agent.sh` removes the collector, timer, logrotate configuration, and optionally its data.
- **Build & project layout cleanup**:
  - Per-component Dockerfiles and run scripts relocated into their own subdirectories: `sonar/Dockerfile.sonar`, `adbox/Dockerfile.adbox`, `adbox/Dockerfile.test`, `adbox/adbox.sh`, `adbox/run_test.sh`, `sonar/sonar.sh` (replacing the former root-level `sonar.Dockerfile`, `adbox.Dockerfile`, `test.Dockerfile`, `sonar.sh`, `adbox.sh`, `run_test.sh`); `build.sh` and all documentation/spec references updated accordingly.
  - Removed the root-level `radar.Dockerfile` (superseded by `radar/Dockerfile.radar-cli` and `radar/Dockerfile.test`) and the per-component `.devcontainer/adbox` and `.devcontainer/radar` dev container configs, consolidating on the single root `.devcontainer/devcontainer.json`.
  

# 1.1.0 (2026-05-19)

## Added

- **Web scanning detection scenario**: New production-ready RADAR scenario for detecting web-layer attacks:
  - **Signature-based detection** on Apache/Nginx HTTP access logs using built-in `web-log` decoder
  - **Automated response** with firewall-drop active response and email notifications for high-risk detections
  - **Full documentation**: Scenario guide ([scanning_detection_explained.md](docs/manual/radar_docs/radar-scenarios/scanning_detection_explained.md)) with objectives, detection methodology, manual setup, and deployment instructions
  - **System requirements and testing specification**: Formal requirement specification for web scanning detection with acceptance criteria and test specification are delivered
  - **Test report**: Added test report execution for `scanning_detection` scenario
- **RADAR default-rule support**: 
  - **Default active response and rule mapping**: Updated `radar/scenarios/active_responses/ar.yaml` and `radar/scenarios/ossec/radar-default-ossec-snippet.xml` to include the new default warning rule IDs `23503`, `23504`, and `23505`, and to use `authentication_failures` rule group
  - **Test and validation coverage**: Added test specifications and execution reports for the default-rule flow, active response handling, and simulation behavior across `TST-053` and `TST-054`
  - Added a new `default` simulation so the default Wazuh ruleset can be exercised end to end from the existing simulation entrypoints
  - `default` is now an explicit scenario option and is restricted to `--agent remote`
  - Added `scenarios.default.simulate` configuration support in `radar/config.yaml`
  - Extended `radar/roles/wazuh_agent/playbooks/simulate.yml` with a new `default` block that downgrades to vulnerable version and schedules an independent safety-net restore after `safety_net_minutes`

## Modified

- **Rule group support**: Consolidated RADAR Active Response script with the support of rule group additional to rule ID.
- **Unit test updates**: Adjusted `radar/tests/py/test_radar_ar.py` to cover the canonical rule group naming and accurate scenario identification behavior.


# 1.0.0 (2026-05-05)

## Added

- **Web interface**: Flask-based control panel (`app.py`) serving four pages with a functional deployment of RADAR scenarios.
  - **Active Responses page**: per-scenario configuration of risk weights, signature and anomaly detection scoring, time windows, tier boundaries, and per-tier mitigation actions.
  - **Infrastructure page**: full Ansible inventory management with cards for each manager and agent showing connection type, IP, and credential status.
  - **Connectors page**: credential and URL management for OpenSearch, Wazuh API, OpenSearch Dashboards, SMTP, DECIPHER, and Webhook. 
  - **Deploy page**: three-tab interface for running `build-radar.sh` (Build & deploy), `run-radar.sh` (Run Anomaly Detector, Hybrid and Anomaly ML scenarios only), and `health-radar.sh` (Status). 
  - **Vault and credential management**: Ansible Vault integration storing sudo passwords encrypted in `host_vars/<name>.yml`. The vault password is held in a server-side in-memory session (never written to disk) tied to a `radar_vault_sid` cookie, with create, unlock, and lock flows. SSH key passphrases are managed in the same session and used to drive a short-lived `ssh-agent` process for the duration of each remote Ansible run.
  - **REST API**: API under `/api/` covering scenarios, connectors, infrastructure CRUD, health checks, deploy streaming, vault, and SSH passphrase session management. 
  - **Software Design Specification**: software design specification for the RADAR GUI covering module structure, Flask application architecture, orchestrator module design decisions, the credential and session security model
  - **System requirements**: SRS-063 (REST API contract), SRS-064 (frontend specification), and SRS-065 (Ruleset-as-Code) define the three new subsystems
- **GeoIP frequency rule**: New rule detects high-frequency authentication attempts from non-whitelisted countries, providing escalation path for coordinated geographic anomalies
- **Off-hour login detection scenario specification** (`SRS-062`): New system requirement for per-user behavioral baseline detection of authentication events outside business hours (Mon–Fri, 07:00–20:00) using OpenSearch RCF with `data.user.keyword` categorical field
- **Ruleset as Code (RaC)**: GitHub Actions-based CI/CD pipeline for developing, reviewing, and deploying Wazuh rules and decoders without direct server access.
- **Test case and execution report**: TST-050 (SONAR Linux resource monitoring scenario, v1.0) and TRP-040 (execution report: 6/6 steps passed on 2026-05-04, debug mode)
- **New manual pages**: `radar-gui-user-manual.md` (GUI user guide with first-time setup checklist), `radar-rules.md` (Wazuh rules repository overview), `radar-risk-engine-roadmap.md` (CTI integration strategy), and `suspicious-login-extensibility-guide.md` (protocol extensibility guide)

## Modified

- **Active response logging**: Enhanced `radar_ar.py` to always log planned mitigations including `would_be_mitigations` when `allow_mitigation` is false, improving observability and audit trail for response decisions
- **Filebeat pipeline volume mapping**: the Wazuh archives ingest pipeline was configured with volume-mapped binding.
- **Ansible playbook documentation** (`radar-manager-ansible-playbook.md`): Updated task file table, variable tables, and per-block step descriptions
- **RADAR container hardening**: Applied security hardenings for RADAR containers' dockerfiles
- **Documentation review**: corrected factual and logic errors, and removed all cross-document duplication by consolidating repeated content to a single authoritative location per topic
- **Product presentation website**: Extended `product-presentation.html` with a RADAR GUI gallery section (four screenshots: Scenarios, Infrastructure, Connectors, Deploy); moved scenario screenshot from main README to `radar/README.md` and replaced it with a GIF walkthrough; simplified roadmap to reflect delivered items
- **SpecEngine C5-DEC v1.3 upgrade**: Added the dependency content fingerprinting feature of SpecEngine to IDPS-ESCAPE

## Fixed

- Decoder parsing for domain:port format in authentication event enrichment
- Re-attaches an existing monitor to a newly created detector when the stored `detector_id` is stale.
- Updated `test_monitor.py` and simulation test fixtures to reflect the new monitor re-attach logic and the `get_scenario_simulate` import added to the scenario scripts.

# 0.10 (2026-04-15)

## Added

- **Default rules**: Support for low-friction baseline threat detection framework for rapid RADAR deployment without prerequisite data preparation
- **SONAR per-bucket max aggregation**: New `max_numeric_fields` configuration key for `FeatureConfig` and scenario YAML files; fields listed there produce an additional `<field>__max` column computed via per-bucket `resample().max()` alongside the existing mean, enabling detection of brief spikes (e.g. a 55-second CPU burst) that bucket averaging would obscure
- **SONAR alert filter**: New `alert_filter` configuration key for `FeatureConfig` and scenario YAML files; accepts an arbitrary OpenSearch query fragment forwarded as a `bool.must` clause to `search_alerts()`, scoping ingestion to a specific rule group or rule ID set and preventing unrelated alert types from diluting the feature signal
- **SONAR resource-monitoring derived features**: Five new threshold-based derived features added to `WazuhFeatureBuilder._extract_derived_features()`: `is_cpu_high` (≥ 80 %), `is_cpu_critical` (≥ 95 %), `is_memory_high` (≥ 80 %), `is_memory_critical` (≥ 95 %), and `is_high_load` (`1min_loadAverage` ≥ 4.0); values are averaged per bucket, producing the fraction of alerts in that minute where the threshold was exceeded
- **SONAR scenario `derived_features` flag**: New `derived_features` boolean field in `TrainingScenario` (default `true`) properly wired from YAML through `cmd_scenario()` into `FeatureConfig`, replacing the previous no-op YAML key
- **Linux resource monitoring scenario improvements**: Updated `sonar/scenarios/linux_resource_monitoring.yaml` with additional numeric fields (`data.disk_usage_%`, `data.1min_loadAverage`, `data.5min_loadAverage`, `data.15min_loadAverage`), `max_numeric_fields` for CPU and memory spike detection, and `alert_filter` scoped to `rule.groups: performance_metric` matching Wazuh rules 100054–100060
- **SONAR test coverage**: new unit tests across `test_engine_and_features.py` (`TestMaxAggregation`, `TestResourceDerivedFeatures`), `test_scenario.py` (`TestTrainingScenarioNewFields`), and `test_wazuh_and_pipeline.py` (`TestAlertFilterForwarding`) covering max column generation, all five resource derived feature thresholds, new `TrainingScenario` field defaults, YAML parse/roundtrip, and `alert_filter` forwarding to `search_alerts()`
- **User interface prototype**: Added UI prototypes for the RADAR web interface, covering four functional screens: scenario binding to active response, AR configuration (weights, tiers, mitigations), manager and agent cluster management, and DECIPHER/Wazuh connector configuration.

## Fixed

- Poetry entrypoint script conflict resolution issue (adbox and sonar)

## Modified

- **Unified configuration files**: Consolidated scenario parameters from three sources into a single `radar/config.yaml` file
  - Added optional `ingest:` section under applicable scenarios for data ingestion parameters
  - Added optional `simulate:` section under all scenarios for RADAR test framework simulation parameters
  - All scenario configuration (detector/monitor, ingestion, and simulation settings) now co-located in `radar/config.yaml` for simplified management
- **SONAR `TrainingScenario`**: Extended with `derived_features`, `alert_filter`, and `max_numeric_fields` fields; `UseCase.from_yaml()` and `to_yaml()` updated to parse and emit all three
- **SONAR `cli.py`**: `cmd_scenario()` now propagates `derived_features`, `alert_filter`, and `max_numeric_fields` from the scenario into `cfg.features`; `_execute_training_phase()` and `_run_single_detection()` pass `query=cfg.features.alert_filter` to every `search_alerts()` call
- **SONAR feature log line**: Updated to report `N numeric + M max + D derived + C categorical = total` columns

## Modified

- **Unified configuration files**: Consolidated scenario parameters from three sources into a single `radar/config.yaml` file
  - Added optional `ingest:` section under applicable scenarios for data ingestion parameters
  - Added optional `simulate:` section under all scenarios for RADAR test framework simulation parameters
  - All scenario configuration (detector/monitor, ingestion, and simulation settings) now co-located in `radar/config.yaml` for simplified management

# 0.9 (2026-04-01)

## Added

- **Apache/Nginx web access log support for GeoIP detection**: Extended GeoIP scenario to monitor HTTP/HTTPS requests in addition to SSH authentication
  - New `accesslog` decoder (`0375-web-accesslog.xml`) for parsing Apache and Nginx web server access logs
  - New detection rule 100902 for identifying non-whitelisted country web access
  - Updated `SRS-055` with web server access log detection requirements and acceptance criteria
  - Extended unit tests for GeoIP enrichment functionality
- **Multi-node Wazuh deployment support**: Full support for multi-node Wazuh manager topologies
- **Webhook service bootstrap improvements**: Separate `bootstrap_webhook.yml` Ansible task for independent webhook deployment
- **Optional data ingestion for flexible detector training**: New `--ingest` flag for `run-radar.sh` script
  - Control synthetic dataset ingestion during scenario deployment
  - Enables both fresh deployments with training data and production deployments with live data
  - Updated documentation with usage examples and guidance on when to use/skip ingestion
  - BATS test case validating `--ingest` flag behavior
- **Test Case Specification TST-049**: New comprehensive test specification for RADAR integrity testing with a resulted report `TRP-038`
- A "What's new" page to the product presentation website highlighting the main features of our release notes

## Modified

- **GeoIP detection scenario**: Updated to support both SSH authentication and HTTP/HTTPS web access monitoring
- **DECIPHER incident endpoint**: Active Response was updated to new incident endpoint specification.
- **RADAR deployment documentation**:
  - `radar-getting-started.md`: Added multi-node deployment mode and configuration parameter documentation. Specified precondition details for Ansible executable.
  - `radar-architecture.md`: Added multi-node Wazuh deployment section with topology guidance
  - `radar-run-ad.md`: Updated with `--ingest` flag documentation and data ingestion guidance
  - `radar-manager-ansible-playbook.md`: Webhook bootstrap section explained
  - `geoip_detection_explained.md`: Added Apache/Nginx web server configuration for GeoIP monitoring
- **Specifications** (`docs/specs/srs/SRS-055.md`):
  - Expanded scope to include Apache/Nginx web access log monitoring
  - Added rule `100902` specifications for web server access control via GeoIP
  - Updated acceptance criteria with web access log test cases

## Fixed

- Improved webhook container initialization reliability with state-aware checks and retry logic
- Enhanced anomaly detection accuracy through configurable threshold-based filtering rules
- Health check validation now uses explicit file lists instead of pattern matching for higher reliability

# 0.8.1 (2026-03-16)

## Modified

- Revisions in the main README

# 0.8 (2026-03-15)

## Added

- **SATRAP-DL DECIPHER integration**: Replaced `SatrapClientMock` with a fully operational `DecipherClient` for real-time CTI analysis and incident case creation via the DECIPHER REST API (`analyze` and `create_incident` endpoints)
- **RADAR Health Check**: manager and agent side health checks using ansible tasks for RADAR elements via an entrypoint `health-radar.sh`
- **RADAR simulation**: attack simulation for 3 RADAR scenarios `simulate-radar.sh` orchestration script: Python simulation modules for GeoIP, log volume, and suspicious login
- **Software design specifications**: New HARC, LARC and SWD items for technical specs completeness
  - Explicit implementation reference sections linking to actual source files
  - Structured behavioral specifications
- **Tech specs README**: New `docs/specs/README.md` documenting the specification structure and publishing workflow based on C5-DEC
- **SpecEngine C5DEC v1.2 upgrade**: All SpecEngine scripts consolidated under `docs/specs/SpecEngine/`; new tools added: `c5graph.py` (interactive spec graph), `c5mermaid.py` (Mermaid diagram rendering), `doorstop_yml_to_md.py` (item migration helper), `prune_bad_links.py` (link hygiene); `dev.Dockerfile` extended with Node.js 20, Chromium and Mermaid CLI for diagram rendering
- **C5DEC traceability statistics script** (`docs/specs/SpecEngine/c5traceability.py`): generates traceability matrix coverage metrics including SRS test coverage, SRS design coverage, MRS specification coverage, HARC implementation coverage, TST execution coverage, defect severity summary, and overall health score; produces console output and HTML report (`docs/traceability/traceability_stats.html`)
- **C5-DEC interactive items browser** (`docs/specs/SpecEngine/c5browser.py`): generates a standalone Bootstrap + DataTables HTML page (`docs/traceability/items_browser.html`) with sortable and filterable tables for all Doorstop document types
- **C5-DEC specifications graph viewer**: visual interactive graph for browsing the interlinked specification and design artifacts
- **RADAR simulation ansible**: Ansible playbook for remote agent simulation support with SSH key authentication
- **RADAR simulation specs**: Technical specifications (SWD, SRS and TST) for RADAR simulation
- **RADAR Health Check specs**: Technical specifications (manual, SWD and SRS) for RADAR Health check
- **TRP document type**: TRA and TRB Doorstop document types merged into a single TRP (Test Case Execution Report) document type; v0.8 test campaign results captured in TRP-030 through TRP-037
- **SRS-061**: New system requirement specifying the tiered active response logic with DECIPHER risk-based decision making
- **Product website**: New IDPS-ESCAPE product presentation page (`docs/website/product-presentation.html`)

## Modified

- **Software design specifications**: Refactored HARC, LARC and SWD items for improved clarity and maintainability
  - Removed verbose pseudocode in favor of concise algorithmic descriptions
  - Improved formatting consistency with formulas, tables, and diagrams
  - Decoupled specification documents from implementation details
  - Enhanced traceability between design specs and source code
- **RADAR scenario**: new suspicious login correlation rule
- **RADAR scenario SRS items**: Refined and condensed SRS-050 through SRS-058 for improved clarity and conciseness; removed legacy `srs.xlsx` binary artifact
- **GeoIP SRS items**: Fixed content and formatting of SRS items related to GeoIP detection scenario; rebuilt traceability HTML pages
- **Tech specs publish script** (`docs/specs/publish.sh`): Updated to invoke scripts from `docs/specs/SpecEngine/`; integrated calls to `c5traceability.py` and `c5browser.py` for automatic report generation on publish
- **`pyproject.toml`**: Added `rich` (>=13.0) and `pyyaml` to the `docs` dependency group
- **Active Response mitigations**: Updated the command invocation syntax, extended `terminate_service.sh` to support `.service` units; updated LARC to document service support, and corrected the log format.
- **RADAR helper**: Removed the velocity cap; updated the calculation to use the timestamp from the log instead of the processing time; introduced a constant `dt_eps` to prevent division by zero when events share the same timestamp.
- **RADAR helper unit tests**: unit tests for RADAR helper `/radar/tests/py/test_radar_helper.py` reflect the new changes; additionally, two new tests were added to verify that country-change and ASN novelty tracking are maintained independently per user
- **RADAR helper specifications**: HARC, LARC and SWD items for RADAR helper were updated according to the updates made
- **Detector parameterization support**: included parameterization via `config.yaml` such as `rules`, `result_index_min_age`, `result_index_min_size`, `result_index_ttl` and `flatten_custom_result_index`
- **Tiered AR configuration**: Introduced `tier1_min` (Tier 0 boundary) to handle low-risk events without escalation; split `mitigations` into per-tier `mitigations_tier2` and `mitigations_tier3`; removed the now-redundant `risk_threshold` and `create_case` config keys
- **IOCExtractor**: Added country, ASN, and agent fields to the extracted IOC set; domain extraction now filters out file-extension-like TLDs via a blocklist
- **RADAR active response unit tests** (`radar/tests/py/test_radar_ar.py`): Extended for `DecipherClient` and incident endpoint coverage
- **DECIPHER environment configuration**: FLOWINTEL env vars replaced by `DECIPHER_BASE_URL`, `DECIPHER_VERIFY_SSL`, `DECIPHER_TIMEOUT_SEC` in `env.example` and `health-radar.sh`
- **RADAR documentation**: Updated `radar-architecture.md` and `radar-active-response.md` for the tiered DECIPHER logic; updated `radar-getting-started.md`
- **RADAR README**: Added MISP integration explanation and screenshots
- **Context diagram**: Removed direct CTI arrow from IDPS-ESCAPE context diagram

## Fixed

- **Numerical table sorting in `c5browser.py`**: Fixed incorrect alphanumeric sorting of requirement ID columns; columns with numeric suffixes (e.g. SRS-001, SRS-010) now sort numerically rather than lexicographically
- **`stop-radar.sh`**: Removed hardcoded `PROJECT=soar-radar` variable that caused Docker Compose project naming conflicts
- **`simulate-radar.sh`**: Fixed container name lookup to use the correct nested `scenarios` key in the YAML config

# 0.7 (2026-02-09)

## Added

- **SONAR (SIEM-Oriented Neural Anomaly Recognition)**: multivariate anomaly detection subsystem for Wazuh, a redesign and rewrite of ADBox
  - Powered by Microsoft's anomaly detection library implementing MTAD-GAT (time-series-anomaly-detector)
  - Complete SONAR subsystem with dedicated modules including CLI, engine, features, pipeline, and configuration modules
  - YAML-based scenario configuration system for repeatable detection workflows
  - CLI with `train`, `detect`, `scenario`, and `check` commands
  - Debug mode for offline testing with synthetic/historical JSON data without requiring Wazuh infrastructure
  - Support for real-time, batch, and historical detection modes
  - Categorical feature support with one-hot encoding (top-k categories per field)
  - Data shipping module (`sonar/shipper/`) for streaming anomalies to Wazuh data streams (RADAR integration)
  - Synthetic alert generation for sparse data scenarios with configurable modes (constant, random, copy)
  - Pre-built scenario templates: brute force detection, lateral movement, privilege escalation, Linux resource monitoring
  - Comprehensive test data including 12,000+ normal baseline alerts and attack scenario datasets
  - Full test suite in `tests/sonartests/` with test modules covering CLI, engine, features, scenarios, and integration
  - Complete documentation suite in `docs/manual/sonar_docs/`: architecture, setup, scenario guide, data shipping, troubleshooting, UML diagrams
- **RADAR lightweight risk engine** for real-time risk computation and tiered automated response
  - Mathematical formalization of risk calculation combining AD signals, signature-based detection, and CTI
  - Normalized risk scores (0-1) with configurable tier boundaries
  - Three-tier response system: Tier 1 (notify), Tier 2 (notify + remediate + case creation), Tier 3 (notify + isolate)
  - Time-boxed IOC extraction and context collection within configurable time windows
  - Scenario-to-rule mapping system for automated scenario identification
  - Consolidated active response script (`radar/scenarios/active_responses/radar_ar.py`) replacing scenario-specific implementations
  - Risk calculation documentation and specifications in `docs/manual/radar_docs/radar-risk-math.md`
- **FlowIntel integration** for automatic risk-oriented case creation upon anomaly detection
  - Initial minimal version of PyFlowintel as a standalone, self-contained piece of code in `radar_ar.py`
  - API clients for RADAR to communicate with FlowIntel and Wazuh
  - Note: Temporary implementation - future releases will migrate to DECIPHER REST API; initial implementation in RADAR has been further developed as part of project CyFORT and released as [PyFlowintel](https://github.com/AbstractionsLab/PyFlowintel)
- **SATRAP-DL DECIPHER CTI analysis integration** for real-time CTI analysis and incident case handling (stub/mock for now in `radar_ar.py`, integration planned for next update)
- **RADAR documentation**: New comprehensive guides in `docs/manual/radar_docs/`
  - `radar-architecture.md`: System architecture and component diagrams
  - `radar-active-response.md`: Active response logic flows and tier-based actions
  - `radar-risk-math.md`: Mathematical specification of risk engine
  - Scenario-specific guides: GeoIP detection, log volume, suspicious login
- **Dev container reorganization**: Separated configurations for different workflows
  - `.devcontainer/devcontainer.json`: Default lightweight SONAR-focused container
  - `.devcontainer/adbox/devcontainer.json`: ADBox legacy development environment
  - `.devcontainer/radar/devcontainer.json`: RADAR development environment
- Added SRS for ransomware detection scenario
- RADAR configuration in `radar/scenarios/active_responses/ar.yaml`: Risk-based active response configuration
- RADAR responses as lock user and terminate service oriented for Linux OS
- Added software validation test case `TST-049`-`TST-059` for `v0.7`
- Test results from `TRB-016` to `TRB-023` for `v0.7` after software validation test case executions
- Technical documentations for RADAR parts in `/docs/manual/radar_docs/`

## Modified

- **ADBox maintenance status**: Designated as legacy AD engine (MTAD-GAT) for research purposes only
  - New production deployments should use SONAR
  - ADBox retained for research continuity and algorithm comparison
  - Test files reorganized into `tests/adboxtests/` subdirectory
- **RADAR architecture**: Refactored design and restructured repository organization
- **Ansible automation**: Switched Wazuh manager customizations to persistent volume-mapped host paths
- **Active responses**: Consolidated multiple scenario-specific scripts into single generalized `radar_ar.py` implementation
- **Agent settings**: Moved agent-side configuration from per-agent tasks to centralized manager deployment using Wazuh `agent_config`
- **Wazuh version**: Upgraded to 4.14.1
- **stop-radar.sh**: Extended to support remote deployment options
- **Risk-based active response**: Implemented with FlowIntel case creation and tiered response logic
- **Project structure**: Renamed `soar-radar/` folder to `radar/` for consistency
- **pyproject.toml**: Refactored dependency groups for SONAR, ADBox, and RADAR subsystems

## Fixed

- **MVAD predict() TypeError**: Handle library signature changes by trying `context=` parameter first, then falling back to positional arguments
- **DataLoader validation**: Pre-validate training sample counts to prevent `num_samples=0` errors with informative error messages
- **SONAR configuration**: Fixed config file handling and default arguments
- **Dev container**: Fixed IDPS-ESCAPE dev container after ADBox folder refactoring

# 0.6 (2025-12-18)

## Added

- Documentation on the internals of `run-radar.sh` (`/docs/manual/radar-run-ad.md`): comprehensive guide to the three-stage pipeline (data ingestion, detector creation, monitor setup)
- New RADAR log volume scenario configurations: `agent-conf.xml`, `agent-config.xml`, `radar-pipeline.json`, `radar-transform.json`, and `wazuh_ingest.py`
- Refactored Ansible playbook tasks for Wazuh manager: modularized role split into `bootstrap.yml`, `host.yml`, `decoders.yml`, `rules.yml`, `responses.yml`, `ossec.yml`, `filebeat.yml`, `lists.yml`, and `stage.yml` for improved maintainability
- Archive of original monolithic Ansible playbook: `roles/wazuh_manager/tasks/archive/main_original.yml`

## Modified

- Main README
- RADAR README and main README updated with v0.5.3 information
- Technical documentation of automated Wazuh and RADAR deployment and activation: `/docs/manual/radar-manager-ansible-playbook.md`
- RADAR configuration in `config.yaml`: updated with log volume scenario parameters and detector configuration adjustments
- Ansible playbook main.yml: refactored from monolithic 1542 lines to modular tasks
- RADAR `monitor.py`: enhanced webhook and monitor configuration
- RADAR `webhook.py`: improved alert handling and integration
- RADAR `detector.py`: added connectivity improvements
- Exact launch commands used in `TRB-009`, `TRB-010` and `TRB-011` 
- Test results updated in `TRB-009`, `TRB-010`, `TRB-011`, `TRB-012`, and `TRB-015` for `v0.5.3` after software validation test case executions
- SRS-056 and TST-045, TST-048 specification updates
- RADAR suspicious login rules: enhanced detection logic in `local_rules.xml`
- Rebuilt the traceability web site
- Docker compose configuration cleanup in `docker-compose.core.yml`

## Fixed

- bugs in RADAR build corrupting previously installed scenarios depending on the order of execution
- RADAR Dockerfile.radar-cli: corrected CLI image configuration
- Log volume scenario README: resolved deployment documentation gaps
- Log volume detector template and pipeline configurations for improved aggregation accuracy
- Suspicious login helper script refactored into inline detection logic (removed `radar-auth-helper.py`, integrated directly into rules)

# 0.5.2 (2025-12-09)

## Modified

- Main README
- Detailed technical documentation of automated Wazuh and RADAR deployment and activation: `/docs/manual/radar-manager-ansible-playbook.md`
- Validation test verdicts in `TRB-013` and `TRB-014`
- Validation test results updated in `TRB-009`, `TRB-010` and `TRB-011` for `v0.5.1` after test reruns
- Rebuilt the traceability web site

# 0.5.1 (2025-12-09)

## Added

- Detailed technical documentation of the automation pipeline for the Wazuh manager and all the RADAR core stack: `/docs/manual/radar-manager-ansible-playbook.md`

## Modified

- Main README, RADAR README, ADBox README, and user manual README

## Fixed

- RADAR email notification automated response, used by suspicious login, geo ip detection and log volume size change detection
- RADAR `build-radar.sh` for the `log_volume` scenario, previously broken when run after building other scenarios

# 0.5 (2025-12-09)

## Added

- Dataset standardization via RADAR helpers to enable usage of RADAR on real Wazuh data
- 3 new RADAR scenario implementations capable of operating on real Wazuh monitoring data:
    - RADAR scenario: Signature-based anomaly detection of connection from non-whitelist countries
    - RADAR scenario: ML-based anomaly detection for unusual changes in log volumes
    - RADAR scenario: Signature-based anomaly detection for suspicious login (failed attempts burst and impossible travel)
- New dev container config file and Dockerfile for a lightweight dev container without pre-installing all ADBox dependencies
- Fully automated RADAR deployment, including core IDPS-ESCAPE dependencies (Wazuh manager and agents) powered by Ansible, managed and bootstrapped via `soar-radar/build-radar.sh` and `soar-radar/run-radar.sh`
- Support for remote Wazuh Manager for RADAR (Wazuh manager deployed on a VM different from the orchestration node)
- System requirement for new use case: detection of connection from non-whitelisted country list
- System requirement for new use case: anomalous size change of certain logs per endpoint
- RADAR and RATF technical specifications `HARC`, `LARC`, `SRS` and `SWD` added
- RADAR TST and TRB specifications for the December release validation test campaign

## Modified

- Migration of technical specs (under `docs/specs`) from YAML to Markdown with YAML front matter
- Moved ADBox dev container JSON config `devcontainer.json` file to `.devcontainer/adbox`
- Assigned meaningful names to both dev container configuration files under `.devcontainer`
- Technical specifications under `docs/specs/` and traceability page: `HARC`, `LARC`, `SRS`, `SWD`, `TST`, `TRB`

## Fixed

- Detection in the RADAR suspicious login scenario

# 0.4 (2025-09-03)

## Added

- New RADAR detection scenarios and Wazuh active/automated responses under `soar-radar`
    - suspicious login: detect anomalies in login patterns, such as logins from unusual locations or at odd hours
    - DDOS detection: identify Distributed Denial-of-Service (DDoS) attacks by monitoring network traffic for unusual spikes
    - C2 malware communication: detect network traffic patterns indicative of malware communication with command-and-control servers
- RADAR automated test framework (`soar-radar/radar-test-framework`) powered by Ansible providing a pipeline for deployment, ingestion, attack simulation, detection, data collection, post-processing and statistical analysis 
- Experiment evaluation module for computing information retrieval measures, e.g. precision, recall, etc.
- Datasets for RADAR experiments
- RADAR automated deployment via Infrastructure as Code (IaC) using Ansible (`deployment/wazuh/ansible`), handling Wazuh server and agents

## Modified

- RADAR insider threat scenario: identifying unusual user activities that may indicate insider threats, such as unauthorized access to sensitive data or abnormal login pattern
- Refactored RADAR scenario implementation
- Documentation of RADAR

## Fixed

- Detector and attack simulator bugs

# 0.3 (2025-06-18)

## Added

- Risk-aware Anomaly Detection-based Active Response (RADAR) scenarios towards the SOAR mission of IDPS-ESCAPE, stored in the `soar-radar` folder at the root
- Integration artifacts for Wazuh, OpenCTI and OpenBAS: `integrations` folder at the root
- C5-DEC publishing code to the tech specs folder
- Manual pages for the RADAR subsystem and CTI integrations to the `soar-radar` and `integrations` folders at the root, respectively

## Modified

- Technical specifications and traceability: added headers to all MRS, SRS and TRB items
- User manual: revisions throughout but mainly the project README, the setup and prerequisites manual page to detail dependencies for resource usage anomaly detection
- Various MRS, SRS, TST and TRB items to improve content and accuracy
- Traceability: regenerated all HTML pages providing artifact traceability

## Fixed

- Errors in the test case specifications

# 0.2 (2025-01-24)

## Added

- Software validation test campaign results for the main v0.1.4 features
- Test policies
- Driver tests
- Minor improvements throughout the code base
- Generic policy method to data shipping
- New technical diagrams (SWD, LARC)

## Modified

- All specs and diagrams (HARC, LARC, SWD, TST, TRA, TRB), user manual and README
- Improved shipping and added new default features
- Refactored: driver, console, data shipper, logging
- CHANGELOG

## Fixed

- Various bugs in the data shipping module, driver, ADBox engine and data transformer
- Rollover policy

# 0.1.4 (2024-11-18)

## Added
- Request-Response handler package: collecting all the functions to generate response and request dictionary (used e.g., by engine pipelines and data shipper)
- Shipper package: dedicated package aimed at shipping outcomes to an external database or application
    - Wazuh Data Shipper sub-package: including the data shipper subclass for shipping detectors' prediction to the Wazuh indexer and to manage detector data streams. This includes a Template Handler taking care of producing ad-hoc OpenSearch templates for the detectors.
- DataCleaner: aimed at removing detector folders and the corresponding data stream in the indexer.
- `siem_mtad_gat/assets/default_configs/mtad_gat_train_config_default_args.json`: configuration file to control the number of threads used by torch.
- Addition of manual pages for the ADBox-Wazuh integration and custom ADBox dashboard creation tutorial
- ADBox driver/CLI options `-s` for installing the Wazuh-oriented data shipping module and running it

## Fixed

- ConfigManager: missing conversion to string, recursive retrieval default arguments.
- Engine: add `.destroy_all_singletons()` to the prediction pipeline, and waiting time for batch prediction
- unit tests: Adapt to changes 

## Modified
- Redirection of logging to unique files
- SPOTManager: implementation of a distinct method for storing and recovering SPOT objects. For offline (i.e., historical) detection using training data, while for online (i.e., batch and realtime) storing distinct objects in the prediction folder.
- Specifications (HARC, LARC, SRS, SWD, TST, TRA, TRB), the user manual and README file
- `siem_mtad_gat/assets/default_configs/mtad_gat_train_config_default_args.json`: default features.

# 0.1.3 (2024-10-14)

## Added

- DetectorConfigManager in `config_managers`
- TimeManager
- Unit tests for: config managers, data managers, mtad_gat functions, spot manager, time manager
- Script for dedicated containerized testing
- Page about ADBox run modes and time management to the user manual
- Custom exceptions

## Fixed

- Time mapping: new time mapping and time management

## Modified

- Engine: integration of new components into the pipeline and refactoring of training and prediction pipelines
- User manual (engine and use cases)
- Driver: adapted to changes in the engine; removed prediction call from the default behavior
- README: instructions for running unit tests
- HARC, LARC and SWD design artifacts
- Centralization of logging into the `commons` logger


# Deprecation

- `engine/mtad_gat/detector.py`: Functionalities delegated to: TimeManager, DetectorConfigManager

# 0.1.2 (2024-09-07)

## Added

- New system/software requirement specification (SRS) items

## Fixed

- Broken relative links in the user manual and README

## Modified

- Technical specifications and traceability graph: revised content and certain high-level architecture (HARC) design artifacts moved to the low-level architecture (LARC) and others to software design (SWD)
- README to provide further usage recommendations and to highlight a few technical points related to the underlying machine learning algorithm
- User manual "overview" page renamed to "README"

# 0.1.1 (2024-09-01)

## Added

- Missing sample detector models to `./siem_mtad_gat/assets/detector_models` discussed in the README: `2d36a80a-c47a-4eb4-bb3e-5b2bfb90dc95` and `cf6e38ba-2cc0-41e1-b2bc-9072d80284fa`

# 0.1 (2024-09-01)

- Initial (Alpha) release of IDPS-ESCAPE
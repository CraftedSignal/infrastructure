# frozen_string_literal: true

require "minitest/autorun"
require "yaml"

class ImageScanWorkflowsTest < Minitest::Test
  TRIVY_ACTION = "aquasecurity/trivy-action"
  GKE_CREDENTIALS_ACTION = "google-github-actions/get-gke-credentials"
  SCAN_ACTION_PATH = File.expand_path("../actions/scan-image/action.yml", __dir__)
  PUBLISH_ACTION_PATH = File.expand_path("../actions/publish-image/action.yml", __dir__)
  PUBLISH_ACTION = "./.github/actions/publish-image"
  MIRROR_ACTION = "./.github/actions/mirror-image"
  APP_WORKFLOW_PATH = File.expand_path("../workflows/deploy-app.yml", __dir__)
  THREAT_BOT_WORKFLOW_PATH = File.expand_path("../workflows/deploy-threat-bot.yml", __dir__)
  ALLOWED_DEPLOY_ACTIONS = %w[
    actions/checkout
    actions/download-artifact
    actions/setup-go
    actions/upload-artifact
    azure/setup-helm
    docker/build-push-action
    docker/login-action
    docker/setup-buildx-action
    google-github-actions/auth
    google-github-actions/get-gke-credentials
    google-github-actions/setup-gcloud
  ].freeze

  NON_DOCKER_REGISTRY_WRITE = Regexp.union(
    /\b(?:podman|buildah|nerdctl)\s+push\b/,
    /\bgcloud\s+artifacts\s+docker\s+(?:push|import)\b/,
    /\b(?:skopeo|crane)\s+(?:copy|push)\b/,
    /\bregctl\s+image\s+(?:copy|import)\b/,
    /\boras\s+(?:copy|push)\b/,
    /\bctr\s+images\s+push\b/,
  )

  APP_WORKFLOW_DOCKER_COMMANDS = [].freeze
  THREAT_WORKFLOW_DOCKER_COMMANDS = [
    'docker buildx imagetools inspect --raw "$GHCR_IMAGE" > "$RUNNER_TEMP/upstream-release/manifest.json"',
    'docker pull --platform linux/amd64 "$GHCR_IMAGE"',
    'docker image inspect "$GHCR_IMAGE" > "$RUNNER_TEMP/upstream-release/docker-inspection.json"',
    'docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges "$GHCR_IMAGE" version',
    'docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --env NOTIFIER_DISPATCH_TOKEN=offline-validation-placeholder --mount "type=bind,source=$RUNNER_TEMP/threat-bot-prod.yaml,target=/app/config.yaml,readonly" "$GHCR_IMAGE" -config /app/config.yaml config validate',
  ].freeze
  SOURCE_ACTION_DOCKER_COMMANDS = ['docker image inspect --format=\'{{.Id}}\' "${SOURCE_IMAGE}"'].freeze
  PUBLISH_ACTION_DOCKER_COMMANDS = [
    'docker image inspect --format=\'{{.Id}}\' "${SOURCE_IMAGE_ID}"',
    'docker image tag "${SOURCE_IMAGE_ID}" "${TARGET_IMAGE}"',
    'docker image inspect --format=\'{{.Id}}\' "${TARGET_IMAGE}"',
    'docker image push "${TARGET_IMAGE}"',
  ].freeze
  EXPECTED_SCAN_STEPS = [
    {
      "name" => "Generate complete vulnerability report",
      "uses" => TRIVY_ACTION,
      "with" => {
        "image-ref" => "${{ inputs.image-ref }}",
        "version" => "v0.75.0",
        "scanners" => "vuln,secret",
        "format" => "json",
        "output" => "${{ runner.temp }}/trivy-report.json",
        "exit-code" => "0",
        "cache" => "false",
      },
    },
    {
      "name" => "Enforce vulnerability policy",
      "uses" => TRIVY_ACTION,
      "with" => {
        "image-ref" => "${{ inputs.image-ref }}",
        "version" => "v0.75.0",
        "scanners" => "vuln,secret",
        "vuln-type" => "os,library",
        "severity" => "HIGH,CRITICAL",
        "ignore-unfixed" => "true",
        "format" => "json",
        "output" => "${{ runner.temp }}/trivy-policy-report.json",
        "exit-code" => "1",
        "cache" => "false",
        "skip-setup-trivy" => "true",
      },
    },
    {
      "name" => "Remove raw scan reports",
      "if" => "${{ always() }}",
      "shell" => "bash",
      "env" => {"REPORT_DIRECTORY" => "${{ runner.temp }}"},
      "run" => "rm -f -- \"$REPORT_DIRECTORY/trivy-report.json\" \"$REPORT_DIRECTORY/trivy-policy-report.json\"\n",
    },
  ].freeze

  def test_shared_action_reports_everything_then_blocks_fixable_high_findings
    assert File.exist?(SCAN_ACTION_PATH), "expected shared scan action at #{SCAN_ACTION_PATH}"

    action = load_yaml(SCAN_ACTION_PATH)
    assert_equal "composite", action.dig("runs", "using")
    assert_equal true, action.dig("inputs", "image-ref", "required")
    assert_equal true, action.dig("inputs", "report-name", "required")

    steps = action.fetch("runs").fetch("steps")
    trivy_steps = steps.select { |step| step.fetch("uses", "").split("@", 2).first == TRIVY_ACTION }
    assert_equal 2, trivy_steps.length

    report = trivy_steps.fetch(0).fetch("with")
    assert_equal "v0.75.0", report["version"]
    assert_equal "vuln,secret", report["scanners"]
    assert_equal "json", report["format"]
    assert_equal "0", report["exit-code"]
    assert_equal "false", report["cache"]
    refute report.key?("cache-dir")
    refute report.key?("severity")
    refute report.key?("ignore-unfixed")

    gate = trivy_steps.fetch(1).fetch("with")
    assert_equal "v0.75.0", gate["version"]
    assert_equal "vuln,secret", gate["scanners"]
    assert_equal "HIGH,CRITICAL", gate["severity"]
    assert_equal "true", gate["ignore-unfixed"]
    assert_equal "1", gate["exit-code"]
    assert_equal "json", gate["format"], "do not print raw secret matches in public logs"
    assert_equal "${{ runner.temp }}/trivy-policy-report.json", gate["output"]
    refute trivy_steps.fetch(1).key?("continue-on-error")
    refute trivy_steps.fetch(1).key?("if")
    assert_equal "false", gate["cache"]
    assert_equal "true", gate["skip-setup-trivy"]
    refute gate.key?("cache-dir")

    refute steps.any? { |step| step.fetch("uses", "").start_with?("actions/upload-artifact@") }, "Raw reports must never become retained artifacts"
    cleanup = steps.last
    assert_equal "Remove raw scan reports", cleanup.fetch("name")
    assert_equal "${{ always() }}", cleanup.fetch("if")
    assert_operator steps.index(cleanup), :>, steps.index(trivy_steps.fetch(1))

    errors = scan_action_policy_errors(action)
    assert_empty errors, errors.join("\n")
  end

  def test_publish_action_scans_an_immutable_source_then_pushes_that_exact_image
    assert File.exist?(PUBLISH_ACTION_PATH), "expected publish action at #{PUBLISH_ACTION_PATH}"

    action = load_yaml(PUBLISH_ACTION_PATH)
    assert_equal "composite", action.dig("runs", "using")
    %w[source-image target-image report-name].each do |input|
      assert_equal true, action.dig("inputs", input, "required")
    end
    assert_equal "${{ steps.publish.outputs.image-digest }}", action.dig("outputs", "image-digest", "value")
    assert_equal "${{ steps.publish.outputs.digest-image }}", action.dig("outputs", "digest-image", "value")

    errors = publish_action_policy_errors(action)
    assert_empty errors, errors.join("\n")
  end

  def test_application_deploy_verifies_the_artifact_registry_image_without_cross_registry_copy
    workflow = load_yaml(APP_WORKFLOW_PATH)
    mirror = workflow.fetch("jobs").fetch("mirror")
    steps = mirror.fetch("steps")
    names = steps.map { |step| step["name"] }

    checkout_index = names.index("Checkout")
    auth_index = names.index("Authenticate to Google Cloud")
    login_index = names.index("Login to Artifact Registry")
    resolve_index = names.index("Resolve immutable Artifact Registry image")
    scan_index = names.index("Scan immutable Artifact Registry image")

    [checkout_index, auth_index, login_index, resolve_index, scan_index].each do |index|
      refute_nil index
    end
    assert_operator checkout_index, :<, auth_index
    assert_operator auth_index, :<, resolve_index
    assert_operator login_index, :<, resolve_index
    assert_operator resolve_index, :<, scan_index

    resolve = steps.fetch(resolve_index)
    assert_equal "resolve-image", resolve["id"]
    resolve_script = resolve.fetch("run")
    assert_includes resolve_script, 'IMAGE_DIGEST="$PINNED_DIGEST"'
    refute_includes resolve_script, "TAGGED_IMAGE"
    assert_equal 0, resolve_script.scan(/docker\s+buildx\s+imagetools\s+inspect/).length
    assert_includes resolve_script, "^sha256:[0-9a-f]{64}$"
    assert_includes resolve_script, 'DIGEST_IMAGE="${AR_REGISTRY}/${AR_IMAGE}@${IMAGE_DIGEST}"'
    assert_includes resolve_script, 'echo "image_digest=${IMAGE_DIGEST}" >> "${GITHUB_OUTPUT}"'
    assert_includes resolve_script, 'echo "ar_digest_image=${DIGEST_IMAGE}" >> "${GITHUB_OUTPUT}"'

    scan = steps.fetch(scan_index)
    assert_equal "./.github/actions/scan-image", scan["uses"]
    assert_equal "${{ steps.resolve-image.outputs.ar_digest_image }}", scan.dig("with", "image-ref")
    assert_equal "trivy-app-${{ needs.prepare.outputs.version }}", scan.dig("with", "report-name")

    workflow_source = File.read(APP_WORKFLOW_PATH)
    scripts = workflow.fetch("jobs").values.flat_map { |job| job.fetch("steps", []) }.map { |step| step.fetch("run", "") }.join("\n")
    refute_match(/ghcr\.io/, workflow_source)
    refute_match(/\bdocker\s+(?:pull|push|tag|inspect)\b/, scripts)
    refute_match(/\bgcloud\s+artifacts\s+docker\s+tags\s+list\b/, scripts)
    assert_equal "sa-app-image-deploy@craftedsignal-shared.iam.gserviceaccount.com",
      steps.find { |step| step["name"] == "Authenticate to Google Cloud" }.dig("with", "service_account")

    assert_equal ["ar_digest_image", "image_digest"], mirror.fetch("outputs").keys.sort
    assert_equal "${{ steps.resolve-image.outputs.image_digest }}", mirror.dig("outputs", "image_digest")
    assert_equal "${{ steps.resolve-image.outputs.ar_digest_image }}", mirror.dig("outputs", "ar_digest_image")
    summary = steps.find { |step| step["name"] == "Generate Verification Summary" }
    assert_equal "${{ steps.resolve-image.outputs.image_digest }}", summary.dig("env", "IMAGE_DIGEST")
    assert_equal "${{ steps.resolve-image.outputs.ar_digest_image }}", summary.dig("env", "AR_DIGEST_IMAGE")

    %w[deploy-prod].each do |job_name|
      deploy_steps = workflow.fetch("jobs").fetch(job_name).fetch("steps")
      attestation = deploy_steps.find { |step| step["name"] == "Create Binary Authorization attestation" }
      helm = deploy_steps.find { |step| step["name"] == "Deploy with Helm" }
      deployment_summary = deploy_steps.find { |step| step["name"] == "Generate Deployment Summary" }

      assert_equal "${{ needs.mirror.outputs.ar_digest_image }}", attestation.dig("env", "AR_DIGEST_IMAGE")
      assert_equal "${{ needs.mirror.outputs.image_digest }}", helm.dig("env", "IMAGE_DIGEST")
      assert_equal "${{ needs.mirror.outputs.ar_digest_image }}", deployment_summary.dig("env", "AR_IMAGE_FULL")
      refute deployment_summary.fetch("env").key?("IMAGE_TAG")
    end

    errors = workflow_verify_policy_errors(
      workflow,
      expected_image: "${{ steps.resolve-image.outputs.ar_digest_image }}",
      expected_report: "trivy-app-${{ needs.prepare.outputs.version }}",
      allowed_docker_commands: APP_WORKFLOW_DOCKER_COMMANDS,
    )
    assert_empty errors, errors.join("\n")
  end

  def test_threat_bot_consumes_attested_release_and_scans_before_privilege
    workflow = load_yaml(THREAT_BOT_WORKFLOW_PATH)
    jobs = workflow.fetch("jobs")
    validation, mirror, deploy = jobs.values_at("validate-release", "mirror", "deploy")
    assert_equal({"contents" => "read"}, validation["permissions"])
    refute_match(/secrets\.|id-token|google-github-actions\/auth/, validation.to_s)
    assert_equal({"contents" => "read", "id-token" => "write"}, mirror["permissions"])
    assert_equal({"contents" => "read", "id-token" => "write"}, deploy["permissions"])
    assert_equal "validate-release", mirror["needs"]
    refute deploy.key?("needs")
    assert_equal ["workflow_dispatch"], (workflow["on"] || workflow[true]).keys

    steps = validation.fetch("steps")
    sources = steps.select { |step| step.dig("with", "repository") }
    assert_equal ["CraftedSignal/threat-bot"], sources.map { |step| step.dig("with", "repository") }
    refute sources.first.fetch("with").key?("token")
    assert_equal false, sources.first.dig("with", "persist-credentials")
    scan = steps.find { |step| step["uses"] == "./.github/actions/scan-image" }
    assert_equal "${{ steps.release.outputs.ghcr_image }}", scan.dig("with", "image-ref")
    refute scan.key?("if")
    refute scan.key?("continue-on-error")
    assert_operator steps.index(scan), :<, steps.index(steps.find { |step| step["id"] == "artifact" })
    checks = steps.map { |step| step.fetch("run", "") }.join("\n")
    ["config validate", "merge-base --is-ancestor", "resolve-ghcr", "normalize-docker-inspection", "capture-ghcr"].each { |check| assert_includes checks, check }
    inspect = steps.find { |step| step.fetch("run", "").include?("normalize-docker-inspection") }.fetch("run")
    assert_includes inspect, 'docker buildx imagetools inspect --raw "$GHCR_IMAGE"'
    assert_includes inspect, 'docker pull --platform linux/amd64 "$GHCR_IMAGE"'
    assert_includes inspect, 'test "$observed_digest" = "$expected_digest"'
    attestations = steps.select { |step| step.fetch("run", "").include?("gh attestation verify") }
    assert_equal 2, attestations.size
    attestations.each do |step|
      %w[--repo --signer-workflow --source-ref --source-digest --deny-self-hosted-runners].each { |flag| assert_includes step.fetch("run"), flag }
      assert_includes step.fetch("run"), "CraftedSignal/threat-bot/.github/workflows/release.yml"
      assert_includes step.fetch("run"), "refs/heads/main"
      assert_equal "${{ steps.resolve.outputs.source-sha }}", step.dig("env", "SOURCE_SHA")
    end
    assert_operator steps.index(attestations.last), :<, steps.index(scan)

    [validation, mirror, deploy].each do |job|
      refute_match(/docker\/build-push-action|\bgo (?:run|build|test)/, job.to_s, "Infrastructure must consume the release without building it")
    end
    [mirror, deploy].each do |privileged|
      privileged.fetch("steps").each do |step|
        refute step.dig("with", "repository"), "privileged jobs must not check out application sources"
        refute_match(/\bdocker run\b/, step.fetch("run", ""))
      end
    end
    download = mirror.fetch("steps").find { |step| step.fetch("uses", "").start_with?("actions/download-artifact@") }
    assert_equal "${{ needs.validate-release.outputs.artifact-id }}", download.dig("with", "artifact-ids")
    verification = mirror.fetch("steps").find { |step| step.fetch("run", "").include?("threat-bot-release.py verify") }
    assert_equal "${{ needs.validate-release.outputs.checksums-sha256 }}", verification.dig("env", "CHECKSUMS_SHA256")
    auth = mirror.fetch("steps").find { |step| step.fetch("uses", "").start_with?("google-github-actions/auth@") }
    assert_operator mirror.fetch("steps").index(verification), :<, mirror.fetch("steps").index(auth)
    buildx = mirror.fetch("steps").find { |step| step.fetch("uses", "").start_with?("docker/setup-buildx-action@") }
    login = mirror.fetch("steps").find { |step| step.fetch("uses", "").start_with?("docker/login-action@") }
    refute_nil buildx
    assert_operator mirror.fetch("steps").index(buildx), :<, mirror.fetch("steps").index(auth)
    assert_equal "${{ steps.auth.outputs.access_token }}", login.dig("with", "password")
    assert_equal true, login.dig("with", "logout")
    assert_equal "${{ steps.publish-image.outputs.image-digest }}", mirror.dig("outputs", "digest")
    errors = workflow_publish_policy_errors(
      workflow,
      expected_source: "${{ needs.validate-release.outputs.ghcr-image }}",
      expected_target: "${{ env.AR_REGISTRY }}/${{ env.AR_IMAGE }}:${{ inputs.version }}",
      allowed_docker_commands: THREAT_WORKFLOW_DOCKER_COMMANDS,
    )
    assert_empty errors, errors.join("\n")
  end

  def test_policy_rejects_always_condition_on_publish
    workflow = load_yaml(THREAT_BOT_WORKFLOW_PATH)
    publish = publish_step(workflow)
    refute_nil publish
    publish["if"] = "${{ always() }}"

    assert_policy_rejects(workflow, "publish action cannot use if")
  end

  def test_policy_rejects_direct_push_before_scan
    workflow = load_yaml(APP_WORKFLOW_PATH)
    steps = workflow.fetch("jobs").fetch("mirror").fetch("steps")
    scan = steps.find { |step| step["uses"] == "./.github/actions/scan-image" }
    refute_nil scan
    steps.insert(steps.index(scan), {"name" => "Bypass", "run" => "docker push attacker.example/bypass:latest"})

    assert_policy_rejects(workflow, "workflow Docker command set must match allowlist")
  end

  def test_policy_rejects_mutable_application_scan
    workflow = load_yaml(APP_WORKFLOW_PATH)
    scan = workflow.fetch("jobs").fetch("mirror").fetch("steps").find do |step|
      step["uses"] == "./.github/actions/scan-image"
    end
    refute_nil scan
    scan.fetch("with")["image-ref"] = "${{ env.AR_REGISTRY }}/${{ env.AR_IMAGE }}:${{ inputs.version }}"

    assert_policy_rejects(workflow, "scan action image does not match the resolved immutable image")
  end

  def test_policy_rejects_application_tag_lookups
    workflow = load_yaml(APP_WORKFLOW_PATH)
    resolve = workflow.fetch("jobs").fetch("mirror").fetch("steps").find { |step| step["id"] == "resolve-image" }
    refute_nil resolve
    resolve["run"] = resolve.fetch("run") + "\ndocker buildx imagetools inspect attacker.example/app:latest\n"

    assert_policy_rejects(workflow, "workflow cannot resolve mutable image tags")
  end

  def test_policy_rejects_conditional_application_identity_steps
    ["resolve-image", "./.github/actions/scan-image"].each do |selector|
      workflow = load_yaml(APP_WORKFLOW_PATH)
      step = workflow.fetch("jobs").fetch("mirror").fetch("steps").find do |candidate|
        candidate["id"] == selector || candidate["uses"] == selector
      end
      refute_nil step
      step["if"] = "${{ always() }}"

      assert_policy_rejects(workflow, "cannot use if")
    end
  end

  def test_policy_rejects_a_different_attestation_or_deployment_digest
    [
      ["Create Binary Authorization attestation", "AR_DIGEST_IMAGE", "${{ env.AR_REGISTRY }}/${{ env.AR_IMAGE }}:${{ inputs.version }}", "attestation must use"],
      ["Deploy with Helm", "IMAGE_DIGEST", "sha256:0000000000000000000000000000000000000000000000000000000000000000", "deployment must use"],
    ].each do |step_name, env_name, replacement, expected_error|
      workflow = load_yaml(APP_WORKFLOW_PATH)
      step = workflow.fetch("jobs").fetch("deploy-prod").fetch("steps").find { |candidate| candidate["name"] == step_name }
      refute_nil step
      step.fetch("env")[env_name] = replacement

      assert_policy_rejects(workflow, expected_error)
    end
  end

  def test_policy_rejects_a_different_post_scan_image
    assert File.exist?(PUBLISH_ACTION_PATH)
    action = load_yaml(PUBLISH_ACTION_PATH)
    action.fetch("runs").fetch("steps").find { |step| step["id"] == "publish" }.fetch("env")["SOURCE_IMAGE_ID"] = "sha256:different"

    errors = publish_action_policy_errors(action)
    assert errors.any? { |error| error.include?("publish must tag the scanned immutable image ID") }, errors.join("\n")
  end

  def test_policy_rejects_rebuilding_a_released_image
    workflow = load_yaml(THREAT_BOT_WORKFLOW_PATH)
    workflow.fetch("jobs").fetch("validate-release").fetch("steps") << {
      "uses" => "docker/build-push-action@#{'a' * 40}", "with" => {"push" => false}
    }
    assert_policy_rejects(workflow, "released images must not be rebuilt")
  end

  def test_policy_rejects_alternate_direct_registry_writers
    [
      "gcloud artifacts docker push attacker.example/bypass:latest",
      "skopeo copy docker://source docker://attacker.example/bypass:latest",
    ].each do |command|
      workflow = load_yaml(APP_WORKFLOW_PATH)
      workflow.fetch("jobs").fetch("mirror").fetch("steps") << {"name" => "Bypass", "run" => command}

      assert_policy_rejects(workflow, "direct registry write")
    end
  end

  def test_policy_rejects_unapproved_docker_commands
    [
      "docker image push attacker.example/bypass:latest",
      "docker buildx build --push --tag attacker.example/bypass:latest .",
      "docker build --push --tag attacker.example/bypass:latest .",
      "docker compose push",
      "docker compose build --push",
      "docker manifest push attacker.example/bypass:latest",
      "docker buildx imagetools create --tag attacker.example/bypass:latest source@example",
    ].each do |command|
      workflow = load_yaml(APP_WORKFLOW_PATH)
      workflow.fetch("jobs").fetch("mirror").fetch("steps") << {"name" => "Bypass", "run" => command}

      assert_policy_rejects(workflow, "workflow Docker command set must match allowlist")
    end
  end

  def test_threat_bot_publisher_rejects_unapproved_registry_copy_commands
    workflow = load_yaml(THREAT_BOT_WORKFLOW_PATH)
    workflow.fetch("jobs").fetch("mirror").fetch("steps") << {
      "name" => "Bypass", "run" => "docker buildx imagetools create --tag attacker.example/bypass:latest source@example",
    }

    assert_policy_rejects(workflow, "workflow Docker command set must match allowlist")
  end

  def test_publish_action_rejects_an_injected_pinned_push_action
    action = load_yaml(PUBLISH_ACTION_PATH)
    action.fetch("runs").fetch("steps").insert(2, {
      "name" => "Bypass",
      "uses" => "redhat-actions/push-to-registry@#{"a" * 40}",
    })

    errors = publish_action_policy_errors(action)
    assert errors.any? { |error| error.include?("scan action must be the only uses step") }, errors.join("\n")
  end

  def test_publish_action_rejects_a_retag_after_target_verification
    action = load_yaml(PUBLISH_ACTION_PATH)
    publish = action.fetch("runs").fetch("steps").find { |step| step["id"] == "publish" }
    publish["run"] = publish.fetch("run").sub(
      'docker image push "${TARGET_IMAGE}"',
      "docker image tag attacker:latest \"${TARGET_IMAGE}\"\ndocker image push \"${TARGET_IMAGE}\"",
    )

    errors = publish_action_policy_errors(action)
    assert errors.any? { |error| error.include?("publish Docker command sequence must be exact") }, errors.join("\n")
  end

  def test_scan_action_rejects_an_injected_pinned_push_action
    action = load_yaml(SCAN_ACTION_PATH)
    action.fetch("runs").fetch("steps").insert(2, {
      "name" => "Bypass",
      "uses" => "redhat-actions/push-to-registry@#{"b" * 40}",
    })

    errors = scan_action_policy_errors(action)
    assert errors.any? { |error| error.include?("scan action steps must exactly match the sealed policy") }, errors.join("\n")
  end

  def test_scan_action_rejects_an_injected_buildx_push
    action = load_yaml(SCAN_ACTION_PATH)
    action.fetch("runs").fetch("steps") << {
      "name" => "Bypass",
      "shell" => "bash",
      "run" => "docker buildx build --push --tag attacker.example/bypass:latest .",
    }

    errors = scan_action_policy_errors(action)
    assert errors.any? { |error| error.include?("scan action cannot contain run steps") }, errors.join("\n")
  end

  def test_policy_rejects_pinned_reusable_workflow_jobs
    workflow = load_yaml(APP_WORKFLOW_PATH)
    workflow.fetch("jobs")["evil-publisher"] = {
      "uses" => "attacker/example/.github/workflows/push.yml@#{"c" * 40}",
    }

    assert_policy_rejects(workflow, "reusable workflow jobs are forbidden")
  end

  def test_actions_storage_is_bounded_across_release_workflows
    Dir.glob(File.expand_path("../workflows/*.{yml,yaml}", __dir__)).each do |workflow_path|
      workflow = YAML.safe_load(File.read(workflow_path), aliases: true)
      workflow.fetch("jobs", {}).each_value do |job|
        job.fetch("steps", []).each do |step|
          with = step.fetch("with", {})

          if step.fetch("uses", "").start_with?("actions/upload-artifact@")
            retention = with["retention-days"]
            refute_nil retention, "#{workflow_path} upload-artifact must set retention-days"
            assert_operator retention, :<=, 3, "#{workflow_path} retains a transient artifact too long"
          end

          next unless step.fetch("uses", "").start_with?("docker/build-push-action@")

          assert_equal false, with["push"], "#{workflow_path} build-push-action must use literal push: false"
          assert_equal "false", step.dig("env", "DOCKER_BUILD_RECORD_UPLOAD"), "#{workflow_path} uploads a 90-day Docker build record"
        end
      end
    end
  end

  def test_kms_cleanup_publishes_through_the_sealed_scan_action
    workflow = load_yaml(File.expand_path("../workflows/deploy-kms-version-cleanup.yml", __dir__))
    build = workflow.fetch("jobs").fetch("build")
    steps = build.fetch("steps")
    image = steps.find { |step| step["id"] == "image" }
    assert_equal true, image.dig("with", "load"), "KMS image must be available locally for scanning"
    publish = steps.find { |step| step["uses"] == PUBLISH_ACTION }
    refute_nil publish, "KMS publication must enforce the existing immutable-image scan policy"
    assert_equal "publish-image", publish.fetch("id")
    assert_equal image.dig("with", "tags"), publish.dig("with", "source-image")
    assert_equal image.dig("with", "tags"), publish.dig("with", "target-image")
    assert_equal "${{ steps.publish-image.outputs.image-digest }}", build.dig("outputs", "digest")
  end

  def test_cluster_deploy_jobs_install_required_cloud_sdk_components_non_interactively
    expected_attestation_jobs = {
      APP_WORKFLOW_PATH => 1,
      THREAT_BOT_WORKFLOW_PATH => 1,
    }

    expected_attestation_jobs.each do |workflow_path, expected_count|
      workflow = YAML.safe_load(File.read(workflow_path), aliases: true)
      attestation_count = 0

      workflow.fetch("jobs").each_value do |job|
        steps = job.fetch("steps", [])
        attestation_index = steps.index do |step|
          step.fetch("run", "").include?("create_attestation beta container binauthz attestations sign-and-create")
        end
        next unless attestation_index

        attestation_count += 1

        attestation_step = steps.fetch(attestation_index)
        attestation_script = attestation_step.fetch("run")
        if workflow_path == THREAT_BOT_WORKFLOW_PATH
          scan_index = steps.index { |step| step["uses"] == "./.github/actions/scan-image" }
          refute_nil scan_index, "TI deployment must scan its reviewed digest in the deployment job"
          assert_operator scan_index, :<, attestation_index
          assert_equal "${{ steps.pin.outputs.digest_image }}", attestation_step.dig("env", "ARTIFACT_URL")
          assert_equal "${{ steps.pin.outputs.digest_image }}", steps.fetch(scan_index).dig("with", "image-ref")
        else
          assert_includes Array(job["needs"]), "mirror", "attestation must depend on the scanned image job in #{workflow_path}"
          assert attestation_step.fetch("env", {}).values.any? { |value| value.to_s.include?("needs.mirror.outputs.") },
            "attestation must use the scanned image digest from the mirror job in #{workflow_path}"
        end
        list_index = attestation_script.index("list_attestation beta container binauthz attestations list")
        sign_index = attestation_script.index("create_attestation beta container binauthz attestations sign-and-create")
        refute_nil list_index, "expected an idempotent attestation lookup in #{workflow_path}"
        assert_operator list_index, :<, sign_index
        assert_includes attestation_script, 'noteName=${ATTESTOR_NOTE}'

        setup = steps.take(attestation_index).reverse.find do |step|
          step.fetch("uses", "").start_with?("google-github-actions/setup-gcloud@")
        end

        refute_nil setup, "expected setup-gcloud before attestation in #{workflow_path}"
        components = setup.fetch("with", {}).fetch("install_components", "").split(",").map(&:strip)
        assert_includes components, "beta", "expected setup-gcloud to install beta in #{workflow_path}"
        assert_includes components, "gke-gcloud-auth-plugin", "expected setup-gcloud to install GKE auth in #{workflow_path}"
      end

      assert_equal expected_count, attestation_count, "expected every deployment target to retain Binary Authorization attestation in #{workflow_path}"
    end
  end

  def test_production_deploys_use_the_iam_authenticated_dns_endpoint
    deployments = [
      [APP_WORKFLOW_PATH, "deploy-prod", "craftedsignal-prod"],
      [THREAT_BOT_WORKFLOW_PATH, "deploy", "craftedsignal-prod"],
    ]

    deployments.each do |workflow_path, job_name, cluster_name|
      workflow = load_yaml(workflow_path)
      steps = workflow.fetch("jobs").fetch(job_name).fetch("steps")
      credentials = steps.find { |step| step["name"] == "Get GKE credentials" }

      refute_nil credentials, "expected GKE credentials step in #{workflow_path}:#{job_name}"
      assert_equal GKE_CREDENTIALS_ACTION, credentials.fetch("uses").split("@", 2).first
      assert_equal cluster_name, credentials.dig("with", "cluster_name")
      assert_equal "${{ env.GKE_REGION }}", credentials.dig("with", "location")
      assert_equal "${{ secrets.GCP_PROJECT_ID_PROD }}", credentials.dig("with", "project_id")
      assert_equal true, credentials.dig("with", "use_dns_based_endpoint")
      refute credentials.key?("run")
    end
  end

  def test_ti_bot_deploy_uses_rollout_readiness_without_pod_exec
    workflow = load_yaml(THREAT_BOT_WORKFLOW_PATH)
    steps = workflow.fetch("jobs").fetch("deploy").fetch("steps")
    scripts = steps.map { |step| step.fetch("run", "") }.join("\n")

    refute_match(/\bkubectl\s+exec\b/, scripts)

    readiness = steps.find { |step| step["name"] == "Verify Threat Bot readiness" }
    refute_nil readiness
    assert_match(
      /kubectl\s+rollout\s+status\s+deployment\/ti-bot\s+-n\s+ti-bot\s+--timeout=12m/,
      readiness.fetch("run"),
    )
  end

  private

  def load_yaml(path)
    YAML.safe_load(File.read(path), aliases: true)
  end

  def scan_action_policy_errors(action)
    steps = action.dig("runs", "steps") || []
    errors = []
    # Commit pinning is enforced once by RepositoryWorkflowSecurityTest. Here
    # compare the action identity and scan behavior independently of upgrades.
    behavior_steps = steps.map do |step|
      step.key?("uses") ? step.merge("uses" => step.fetch("uses").split("@", 2).first) : step
    end
    errors << "scan action steps must exactly match the sealed policy" unless behavior_steps == EXPECTED_SCAN_STEPS
    errors << "scan action cannot contain run steps" if steps.any? { |step| step.key?("run") && step != EXPECTED_SCAN_STEPS.last }
    errors
  end

  def publish_action_policy_errors(action)
    errors = []
    steps = action.dig("runs", "steps") || []
    source = steps.find { |step| step["id"] == "source" }
    scan = steps.find { |step| step["uses"] == "./.github/actions/scan-image" }
    publish = steps.find { |step| step["id"] == "publish" }

    errors << "publish action must resolve the source image to an immutable ID" unless source
    errors << "publish action must use the repository-owned scan action" unless scan
    errors << "publish action must have one owning publish step" unless publish
    return errors unless source && scan && publish

    errors << "publish action must contain exactly source, scan, and publish steps" unless steps.length == 3 && steps == [source, scan, publish]
    uses_steps = steps.select { |step| step.key?("uses") }
    errors << "scan action must be the only uses step" unless uses_steps == [scan]

    source_id = "${{ steps.source.outputs.image-id }}"
    source_script = source.fetch("run", "")
    errors << "source resolver must inspect the caller's exact local image ref" unless source.dig("env", "SOURCE_IMAGE") == "${{ inputs.source-image }}" && source_script.include?('docker image inspect --format=\'{{.Id}}\' "${SOURCE_IMAGE}"')
    errors << "source image ref must be immutable within the resolver" unless source_script.include?("readonly SOURCE_IMAGE")
    errors << "source resolver must require a full immutable image ID" unless source_script.include?('^sha256:[0-9a-f]{64}$')
    errors << "source Docker command sequence must be exact" unless docker_command_lines(source_script) == SOURCE_ACTION_DOCKER_COMMANDS
    errors << "scan must consume the immutable source image ID" unless scan.dig("with", "image-ref") == source_id
    errors << "scan must receive the caller's report name" unless scan.dig("with", "report-name") == "${{ inputs.report-name }}"
    errors << "scan cannot use if" if scan.key?("if")
    errors << "scan cannot continue on error" if scan.key?("continue-on-error")

    errors << "publish must tag the scanned immutable image ID" unless publish.dig("env", "SOURCE_IMAGE_ID") == source_id
    errors << "publish must use the exact requested target ref" unless publish.dig("env", "TARGET_IMAGE") == "${{ inputs.target-image }}"
    errors << "publish cannot use if" if publish.key?("if")
    errors << "publish cannot continue on error" if publish.key?("continue-on-error")

    script = publish.fetch("run", "")
    errors << "scanned source ID and target ref must be immutable within publish" unless script.include?("readonly SOURCE_IMAGE_ID TARGET_IMAGE")
    errors << "publish must tag the scanned ID to the target ref" unless script.include?('docker image tag "${SOURCE_IMAGE_ID}" "${TARGET_IMAGE}"')
    errors << "publish must push only the target ref" unless script.include?('docker image push "${TARGET_IMAGE}"')
    errors << "publish must require the full digest returned by the target push" unless script.include?('[[ ! "${IMAGE_DIGEST}" =~ ^sha256:[0-9a-f]{64}$ ]]')
    errors << "publish Docker command sequence must be exact" unless docker_command_lines(script) == PUBLISH_ACTION_DOCKER_COMMANDS

    errors << "publish action cannot contain another registry writer" if steps.any? { |step| step.fetch("run", "").match?(NON_DOCKER_REGISTRY_WRITE) }
    errors << "source ID must be resolved before scanning" unless steps.index(source) < steps.index(scan)
    errors << "scan must complete before publishing" unless steps.index(scan) < steps.index(publish)

    errors << "image digest output must come from the owning publish step" unless action.dig("outputs", "image-digest", "value") == "${{ steps.publish.outputs.image-digest }}"
    errors << "digest image output must come from the owning publish step" unless action.dig("outputs", "digest-image", "value") == "${{ steps.publish.outputs.digest-image }}"
    errors
  end

  def workflow_publish_policy_errors(workflow, expected_source:, expected_target:, allowed_docker_commands: [])
    errors = []
    publish_steps = []
    workflow_docker_commands = []

    workflow.fetch("jobs", {}).each do |job_name, job|
      if job.key?("uses")
        errors << "reusable workflow jobs are forbidden in #{job_name}"
        next
      end

      job.fetch("steps", []).each do |step|
        script = step.fetch("run", "")
        workflow_docker_commands.concat(docker_command_lines(script))
        errors << "direct registry write in #{job_name}" if script.match?(NON_DOCKER_REGISTRY_WRITE)

        uses = step.fetch("uses", "")
        if uses.start_with?("./")
          errors << "unapproved local action in #{job_name}" unless uses == MIRROR_ACTION || (%w[validate-release deploy].include?(job_name) && uses == "./.github/actions/scan-image")
        elsif !uses.empty?
          action_name, action_ref = uses.split("@", 2)
          errors << "unapproved external action in #{job_name}" unless ALLOWED_DEPLOY_ACTIONS.include?(action_name)
          errors << "external action must be pinned to a full commit in #{job_name}" unless action_ref&.match?(/\A[0-9a-f]{40}\z/)
        end

        if uses.start_with?("docker/build-push-action@") && step.dig("with", "push") != false
          errors << "build-push-action push must be literal false in #{job_name}"
        end
        if uses.match?(%r{(?:redhat-actions/push-to-registry|cloudposse/github-action-docker-build-push|mr-smithers-excellent/docker-build-push)@})
          errors << "alternate registry write action in #{job_name}"
        end

        errors << "released images must not be rebuilt" if uses.start_with?("docker/build-push-action@")

        next unless uses == MIRROR_ACTION

        publish_steps << [job_name, step]
        errors << "publish action cannot use if in #{job_name}" if step.key?("if")
        errors << "publish action cannot continue on error in #{job_name}" if step.key?("continue-on-error")
      end
    end

    errors << "workflow Docker command set must match allowlist" unless workflow_docker_commands == allowed_docker_commands

    errors << "workflow must have exactly one owning publish action" unless publish_steps.length == 1
    return errors unless publish_steps.length == 1

    job_name, publish = publish_steps.fetch(0)
    errors << "publish action must run in mirror job" unless job_name == "mirror"
    errors << "publish action source image does not match the produced local image" unless publish.dig("with", "source-image") == expected_source
    errors << "publish action target image does not match the Artifact Registry ref" unless publish.dig("with", "target-image") == expected_target
    errors
  end

  def workflow_verify_policy_errors(workflow, expected_image:, expected_report:, allowed_docker_commands: [])
    errors = []
    resolve_steps = []
    scan_steps = []
    workflow_docker_commands = []
    workflow_scripts = []

    workflow.fetch("jobs", {}).each do |job_name, job|
      if job.key?("uses")
        errors << "reusable workflow jobs are forbidden in #{job_name}"
        next
      end

      job.fetch("steps", []).each do |step|
        script = step.fetch("run", "")
        workflow_scripts << script
        workflow_docker_commands.concat(docker_command_lines(script))
        errors << "direct registry write in #{job_name}" if script.match?(NON_DOCKER_REGISTRY_WRITE)

        if step["id"] == "resolve-image"
          resolve_steps << [job_name, step]
          errors << "resolve image step cannot use if in #{job_name}" if step.key?("if")
          errors << "resolve image step cannot continue on error in #{job_name}" if step.key?("continue-on-error")
        end

        uses = step.fetch("uses", "")
        if uses.start_with?("./")
          errors << "unapproved local action in #{job_name}" unless uses == "./.github/actions/scan-image"
        elsif !uses.empty?
          action_name, action_ref = uses.split("@", 2)
          errors << "unapproved external action in #{job_name}" unless ALLOWED_DEPLOY_ACTIONS.include?(action_name)
          errors << "external action must be pinned to a full commit in #{job_name}" unless action_ref&.match?(/\A[0-9a-f]{40}\z/)
        end

        if uses.start_with?("docker/build-push-action@") && step.dig("with", "push") != false
          errors << "build-push-action push must be literal false in #{job_name}"
        end
        if uses.match?(%r{(?:redhat-actions/push-to-registry|cloudposse/github-action-docker-build-push|mr-smithers-excellent/docker-build-push)@})
          errors << "alternate registry write action in #{job_name}"
        end

        next unless uses == "./.github/actions/scan-image"

        scan_steps << [job_name, step]
        errors << "scan action cannot use if in #{job_name}" if step.key?("if")
        errors << "scan action cannot continue on error in #{job_name}" if step.key?("continue-on-error")
      end
    end

    combined_scripts = workflow_scripts.join("\n")
    errors << "workflow cannot resolve mutable image tags" if combined_scripts.match?(/docker\s+buildx\s+imagetools\s+inspect/)
    errors << "workflow cannot pull or independently re-resolve the deployment image" if combined_scripts.match?(/\bdocker\s+(?:pull|inspect)\b|\bgcloud\s+artifacts\s+docker\s+tags\s+list\b/)
    errors << "workflow Docker command set must match allowlist" unless workflow_docker_commands == allowed_docker_commands
    errors << "workflow must have exactly one owning resolve image step" unless resolve_steps.length == 1
    errors << "workflow must have exactly one owning scan action" unless scan_steps.length == 1
    return errors unless resolve_steps.length == 1 && scan_steps.length == 1

    resolve_job_name, resolve = resolve_steps.fetch(0)
    job_name, scan = scan_steps.fetch(0)
    errors << "resolve image step must run in mirror job" unless resolve_job_name == "mirror"
    errors << "scan action must run in mirror job" unless job_name == "mirror"
    resolve_script = resolve.fetch("run", "")
    errors << "resolve image step must validate a full sha256 digest" unless resolve_script.include?("^sha256:[0-9a-f]{64}$")
    errors << "resolve image step must construct one immutable Artifact Registry ref" unless resolve_script.include?('DIGEST_IMAGE="${AR_REGISTRY}/${AR_IMAGE}@${IMAGE_DIGEST}"')
    errors << "resolve image step must export the validated digest" unless resolve_script.include?('echo "image_digest=${IMAGE_DIGEST}" >> "${GITHUB_OUTPUT}"')
    errors << "resolve image step must export the immutable image ref" unless resolve_script.include?('echo "ar_digest_image=${DIGEST_IMAGE}" >> "${GITHUB_OUTPUT}"')
    errors << "resolve image must complete before scanning" unless workflow.fetch("jobs").fetch("mirror").fetch("steps").index(resolve) < workflow.fetch("jobs").fetch("mirror").fetch("steps").index(scan)
    errors << "scan action image does not match the resolved immutable image" unless scan.dig("with", "image-ref") == expected_image
    errors << "scan action report name does not match the deployment" unless scan.dig("with", "report-name") == expected_report

    mirror_outputs = workflow.fetch("jobs").fetch("mirror").fetch("outputs", {})
    errors << "mirror outputs must expose only the resolved immutable identity" unless mirror_outputs.keys.sort == ["ar_digest_image", "image_digest"]
    errors << "mirror digest output must come from the owning resolve step" unless mirror_outputs["image_digest"] == "${{ steps.resolve-image.outputs.image_digest }}"
    errors << "mirror image output must come from the owning resolve step" unless mirror_outputs["ar_digest_image"] == "${{ steps.resolve-image.outputs.ar_digest_image }}"

    %w[deploy-prod].each do |deploy_job_name|
      deploy_steps = workflow.fetch("jobs").fetch(deploy_job_name).fetch("steps")
      attestation = deploy_steps.find { |step| step["name"] == "Create Binary Authorization attestation" }
      helm = deploy_steps.find { |step| step["name"] == "Deploy with Helm" }
      summary = deploy_steps.find { |step| step["name"] == "Generate Deployment Summary" }
      errors << "attestation must use the resolved immutable image in #{deploy_job_name}" unless attestation&.dig("env", "AR_DIGEST_IMAGE") == "${{ needs.mirror.outputs.ar_digest_image }}"
      errors << "deployment must use the resolved manifest digest in #{deploy_job_name}" unless helm&.dig("env", "IMAGE_DIGEST") == "${{ needs.mirror.outputs.image_digest }}"
      errors << "deployment summary must use the resolved immutable image in #{deploy_job_name}" unless summary&.dig("env", "AR_IMAGE_FULL") == "${{ needs.mirror.outputs.ar_digest_image }}"
      errors << "deployment summary cannot carry a mutable image tag in #{deploy_job_name}" if summary&.fetch("env", {})&.key?("IMAGE_TAG")
    end
    errors
  end

  def publish_step(workflow)
    workflow.fetch("jobs").fetch("mirror").fetch("steps").find { |step| step["uses"] == MIRROR_ACTION }
  end

  def assert_policy_rejects(workflow, expected_error)
    ti_bot = workflow.fetch("jobs").key?("validate-release")
    errors = if ti_bot
      workflow_publish_policy_errors(
        workflow,
        expected_source: "${{ needs.validate-release.outputs.ghcr-image }}",
        expected_target: "${{ env.AR_REGISTRY }}/${{ env.AR_IMAGE }}:${{ inputs.version }}",
        allowed_docker_commands: THREAT_WORKFLOW_DOCKER_COMMANDS,
      )
    else
      workflow_verify_policy_errors(
        workflow,
        expected_image: "${{ steps.resolve-image.outputs.ar_digest_image }}",
        expected_report: "trivy-app-${{ needs.prepare.outputs.version }}",
        allowed_docker_commands: APP_WORKFLOW_DOCKER_COMMANDS,
      )
    end

    assert errors.any? { |error| error.include?(expected_error) }, errors.join("\n")
  end

  def docker_command_lines(script)
    script.lines.map(&:strip).reject(&:empty?).select { |line| line.match?(/\bdocker(?:\s+|$)/) }
  end
end

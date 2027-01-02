# frozen_string_literal: true

require "minitest/autorun"
require "open3"
require "tmpdir"
require "fileutils"

class SecretScanTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  SCANNER = File.join(ROOT, "scripts/scan-secrets.sh")
  HOOK = File.join(ROOT, ".githooks/pre-push")
  INSTALLER = File.join(ROOT, "scripts/install-git-hooks.sh")
  ZERO = "0" * 40

  def with_repository
    Dir.mktmpdir do |directory|
      repository = File.join(directory, "repository")
      bin = File.join(directory, "bin")
      FileUtils.mkdir_p([repository, bin])
      git(repository, "init", "-q")
      File.write(File.join(repository, "safe.txt"), "baseline marker\n")
      base = commit(repository)
      File.write(File.join(repository, "safe.txt"), "outgoing marker\n")
      head = commit(repository)
      fake = File.join(bin, "trufflehog")
      File.write(fake, <<~'SH')
        #!/bin/bash
        printf '%s\0' "$@" >> "$SCAN_ARGUMENTS"
        printf 'call\n' >> "$SCAN_CALLS"
        printf '%s\n' "${TRUFFLEHOG_PRE_COMMIT-unset}:${HUSKY-unset}:${HUSKY_GIT_PARAMS-unset}" >> "$SCAN_CONTEXT"
        if [ "$1" = filesystem ]; then
          for file in "$@"; do
            if [ -d "$file" ]; then
              printf 'directory\n' >> "$SCAN_DIRECTORIES"
              for child in "$file"/*; do
                [ ! -f "$child" ] || cat "$child" >> "$SCAN_CONTENTS"
              done
            elif [ -f "$file" ]; then
              cat "$file" >> "$SCAN_CONTENTS"
            fi
          done
        fi
        printf '{"level":"info-0","msg":"SENSITIVE_TEST_OUTPUT"}\n'
        printf '{"level":"info-0","msg":"SENSITIVE_TEST_ERROR"}\n' >&2
        if [ "${SCAN_WARNING:-0}" = 1 ]; then
          printf '{"level":"warn","msg":"SENSITIVE_TEST_PARTIAL_SCAN"}\n' >&2
        fi
        cat >/dev/null
        exit "${SCAN_EXIT:-0}"
      SH
      File.chmod(0o755, fake)
      env = {
        "PATH" => "#{bin}:/usr/bin:/bin",
        "SCAN_ARGUMENTS" => File.join(directory, "arguments"),
        "SCAN_CALLS" => File.join(directory, "calls"),
        "SCAN_CONTEXT" => File.join(directory, "context"),
        "SCAN_CONTENTS" => File.join(directory, "contents"),
        "SCAN_DIRECTORIES" => File.join(directory, "directories"),
      }
      yield repository, env, base, head
    end
  end

  def git(repository, *arguments)
    stdout, stderr, status = Open3.capture3("git", "-C", repository,
                                          "-c", "user.name=Secret Scan Test",
                                          "-c", "user.email=test@example.invalid", *arguments)
    raise stderr unless status.success?

    stdout.strip
  end

  def commit(repository)
    git(repository, "add", ".")
    git(repository, "commit", "-qm", "fixture")
    git(repository, "rev-parse", "HEAD")
  end

  def scan(repository, env, *arguments)
    Open3.capture3(env, "bash", SCANNER, *arguments, chdir: repository)
  end

  def test_clean_existing_branch_scans_the_outgoing_range_without_credential_verification
    with_repository do |repository, env, base, head|
      stdout, stderr, status = scan(repository, env.merge("TRUFFLEHOG_PRE_COMMIT" => "1", "HUSKY" => "1", "HUSKY_GIT_PARAMS" => "fixture"), head, base)
      assert status.success?, stderr
      args = File.read(env.fetch("SCAN_ARGUMENTS")).split("\0")
      assert_equal "filesystem", args.first
      refute File.exist?(env.fetch("SCAN_DIRECTORIES")), "directory scans can silently swallow per-file errors upstream"
      assert_includes File.read(env.fetch("SCAN_CONTENTS")), "outgoing marker\n"
      refute_includes File.read(env.fetch("SCAN_CONTENTS")), "baseline marker\n"
      %w[--no-verification --no-update --no-ignore-tag --fail --fail-on-scan-errors].each do |flag|
        assert_includes args, flag
      end
      assert_includes args, "--results=verified,unknown,unverified,filtered_unverified"
      assert_equal "unset:unset:unset\n", File.read(env.fetch("SCAN_CONTEXT"))
      refute_includes stdout + stderr, "SENSITIVE_TEST"
    end
  end

  def test_new_branch_scans_its_full_history
    with_repository do |repository, env, _base, head|
      _stdout, stderr, status = scan(repository, env, head, ZERO)
      assert status.success?, stderr
      assert_includes File.read(env.fetch("SCAN_CONTENTS")), "baseline marker\n"
      assert_includes File.read(env.fetch("SCAN_CONTENTS")), "outgoing marker\n"
    end
  end

  def test_private_artifact_paths_block_even_without_detectable_credentials
    %w[terraform/environments/prod/tfplan saved.tfplan.json terraform/environments/prod/saved.tfplan.backup
       plan_output.txt terraform/environments/prod/drift_output.txt
       terraform-plan-prod.json config/values.tfvars config/.env
       docs/security/internal.md docs/runbooks/evidence/report.json
       terraform/environments/prod/output/audit.csv private-artifacts/note.txt].each do |path|
      with_repository do |repository, env, base, _head|
        destination = File.join(repository, path)
        FileUtils.mkdir_p(File.dirname(destination))
        File.write(destination, "ordinary text without a credential\n")
        head = commit(repository)
        stdout, stderr, status = scan(repository, env, head, base)
        refute status.success?, "private artifact was accepted: #{path}"
        refute_includes stdout + stderr, "ordinary text"
      end
    end
  end

  def test_private_artifact_added_then_deleted_still_blocks
    with_repository do |repository, env, base, _head|
      File.write(File.join(repository, "tfplan"), "ordinary text\n")
      commit(repository)
      File.delete(File.join(repository, "tfplan"))
      head = commit(repository)
      _stdout, _stderr, status = scan(repository, env, head, base)
      refute status.success?
    end
  end

  def test_removing_a_private_artifact_from_existing_remote_history_is_allowed
    with_repository do |repository, env, _base, _head|
      File.write(File.join(repository, "tfplan"), "old private artifact\n")
      base = commit(repository)
      File.delete(File.join(repository, "tfplan"))
      head = commit(repository)
      _stdout, stderr, status = scan(repository, env, head, base)
      assert status.success?, stderr
    end
  end

  def test_public_example_paths_remain_usable
    with_repository do |repository, env, base, _head|
      %w[.env.example terraform.tfvars.example README.md tfplan-guide.md plan_output.txt.example drift_output.txt.example].each do |path|
        File.write(File.join(repository, path), "public example\n")
      end
      head = commit(repository)
      _stdout, stderr, status = scan(repository, env, head, base)
      assert status.success?, stderr
    end
  end

  def test_disguised_archives_are_rejected_before_the_scanner_can_skip_members
    with_repository do |repository, env, base, _head|
      File.binwrite(File.join(repository, "innocent-image.jpg"), "PK\x03\x04opaque archive content")
      head = commit(repository)
      _stdout, _stderr, status = scan(repository, env, head, base)
      refute status.success?
    end
  end

  def test_findings_and_scanner_errors_both_block_without_echoing_raw_output
    with_repository do |repository, env, base, head|
      [183, 1].each do |code|
        stdout, stderr, status = scan(repository, env.merge("SCAN_EXIT" => code.to_s), head, base)
        refute status.success?
        refute_includes stdout + stderr, "SENSITIVE_TEST"
      end
    end
  end

  def test_partial_scan_warning_blocks_even_when_scanner_exits_zero
    with_repository do |repository, env, base, head|
      stdout, stderr, status = scan(repository, env.merge("SCAN_WARNING" => "1"), head, base)
      refute status.success?
      refute_includes stdout + stderr, "SENSITIVE_TEST"
    end
  end

  def test_rewritten_history_gets_a_full_scan_and_annotated_tags_resolve_to_their_commit
    with_repository do |repository, env, base, head|
      git(repository, "checkout", "-qb", "rewritten", base)
      File.write(File.join(repository, "other.txt"), "safe\n")
      divergent = commit(repository)
      _stdout, stderr, status = scan(repository, env, head, divergent)
      assert status.success?, stderr
      assert_includes File.read(env.fetch("SCAN_CONTENTS")), "baseline marker\n"
      File.delete(env.fetch("SCAN_CONTENTS"))
      git(repository, "tag", "-a", "release", "-m", "annotated release metadata", head)
      tag = git(repository, "rev-parse", "release")
      _stdout, stderr, status = scan(repository, env, tag, base)
      assert status.success?, stderr
      assert_includes File.read(env.fetch("SCAN_CONTENTS")), "outgoing marker\n"
      assert_includes File.read(env.fetch("SCAN_CONTENTS")), "annotated release metadata"
    end
  end

  # A commit on top of parent with these extra header lines.
  def raw_commit(repository, parent, header, message)
    person = "Header Marker <test@example.invalid> 1798916086 +0100"
    content = "tree #{git(repository, "rev-parse", "#{parent}^{tree}")}\nparent #{parent}\n" \
              "author #{person}\ncommitter #{person}\n#{header}\n#{message}\n"
    stdout, stderr, status = Open3.capture3("git", "-C", repository, "hash-object", "-t", "commit", "-w", "--stdin", stdin_data: content)
    raise stderr unless status.success?

    stdout.strip
  end

  # GitHub signs every merge, and a signature is random text. On 2 January 2027
  # one looked like a key for Box. Its commit stays in the history, so no pull
  # request could pass any more and nothing could be deployed.
  def test_signature_of_a_commit_is_not_scanned
    %w[PGP SSH].each do |kind|
      with_repository do |repository, env, base, head|
        signature = "gpgsig -----BEGIN #{kind} SIGNATURE-----\n \n wsFcBAABCAAQ+/RANDOMTEXT\n =0PeY\n -----END #{kind} SIGNATURE-----\n \n"
        signed = raw_commit(repository, head, signature, "message marker")
        _stdout, stderr, status = scan(repository, env, signed, base)
        assert status.success?, stderr
        contents = File.read(env.fetch("SCAN_CONTENTS"))
        refute_includes contents, "RANDOMTEXT"
        ["message marker\n", "Header Marker", "outgoing marker\n"].each { |text| assert_includes contents, text }
      end
    end
  end

  def test_anything_else_in_a_signed_commit_is_scanned
    armor = ["-----BEGIN PGP SIGNATURE-----", "-----END PGP SIGNATURE-----"]
    {
      "quoted in the message" => ["", "subject\ngpgsig #{armor[0]}\n \n HIDDENMARKER\n #{armor[1]}"],
      "text in the signature" => ["gpgsig #{armor[0]}\n \n wsFc\n key: HIDDENMARKER\n #{armor[1]}\n", "message"],
      "signature without an end" => ["gpgsig #{armor[0]}\n \n HIDDENMARKER\n", "message"],
      "text after the signature" => ["gpgsig #{armor[0]}\n \n wsFc\n #{armor[1]}\n HIDDENMARKER\n", "message"],
      "another header" => ["note #{armor[0]}\n \n HIDDENMARKER\n #{armor[1]}\n", "message"],
    }.each do |name, (header, message)|
      with_repository do |repository, env, base, head|
        _stdout, stderr, status = scan(repository, env, raw_commit(repository, head, header, message), base)
        assert status.success?, stderr
        assert_includes File.read(env.fetch("SCAN_CONTENTS")), "HIDDENMARKER", name
      end
    end
  end

  def test_merge_resolution_content_is_scanned
    with_repository do |repository, env, base, head|
      git(repository, "checkout", "-qb", "side", base)
      File.write(File.join(repository, "side.txt"), "side marker\n")
      commit(repository)
      git(repository, "checkout", "-qb", "mainline", head)
      git(repository, "merge", "--no-commit", "--no-ff", "side")
      File.write(File.join(repository, "merge-only.txt"), "merge resolution marker\n")
      merge_head = commit(repository)
      _stdout, stderr, status = scan(repository, env, merge_head, base)
      assert status.success?, stderr
      assert_includes File.read(env.fetch("SCAN_CONTENTS")), "merge resolution marker\n"
    end
  end

  def test_git_replacement_refs_cannot_hide_original_object_contents
    with_repository do |repository, env, base, head|
      original = git(repository, "rev-parse", "#{head}:safe.txt")
      replacement = git(repository, "rev-parse", "#{base}:safe.txt")
      git(repository, "replace", original, replacement)
      _stdout, stderr, status = scan(repository, env, head, base)
      assert status.success?, stderr
      assert_includes File.read(env.fetch("SCAN_CONTENTS")), "outgoing marker\n"
    end
  end

  def test_custom_graft_history_is_rejected_before_scanning
    with_repository do |repository, env, base, head|
      File.write(File.join(repository, ".git/info/grafts"), "#{head}\n")
      _stdout, _stderr, status = scan(repository, env, head, base)
      refute status.success?
      refute File.exist?(env.fetch("SCAN_CALLS"))
    end
  end

  def test_large_ranges_scan_every_object_across_batches
    with_repository do |repository, env, base, _head|
      160.times { |n| File.write(File.join(repository, "object-#{n}.txt"), "outgoing object marker #{n}\n") }
      head = commit(repository)
      _stdout, stderr, status = scan(repository, env, head, base)
      assert status.success?, stderr
      contents = File.read(env.fetch("SCAN_CONTENTS"))
      160.times { |n| assert_includes contents, "outgoing object marker #{n}\n" }
      assert_operator File.readlines(env.fetch("SCAN_CALLS")).length, :>=, 2
      refute File.exist?(env.fetch("SCAN_DIRECTORIES"))
    end
  end

  def test_missing_scanner_blocks_new_objects_but_not_deletions
    with_repository do |repository, env, base, head|
      without_scanner = env.merge("PATH" => "/usr/bin:/bin")
      _stdout, _stderr, status = scan(repository, without_scanner, head, base)
      refute status.success?
      input = "(delete) #{ZERO} refs/heads/old #{base}\n"
      _stdout, stderr, status = Open3.capture3(without_scanner, "bash", HOOK,
                                            stdin_data: input, chdir: repository)
      assert status.success?, stderr
      refute File.exist?(env.fetch("SCAN_CALLS"))
    end
  end

  def test_hook_checks_every_update_and_allows_deletions_without_a_scan
    with_repository do |repository, env, base, head|
      input = "refs/heads/one #{head} refs/heads/one #{base}\n" \
              "refs/heads/two #{head} refs/heads/two #{base}\n" \
              "(delete) #{ZERO} refs/heads/old #{base}\n"
      _stdout, stderr, status = Open3.capture3(env, "bash", HOOK, stdin_data: input, chdir: repository)
      assert status.success?, stderr
      assert_equal 2, File.readlines(env.fetch("SCAN_CALLS")).length
    end
  end

  def test_installed_hook_survives_missing_worktree_scripts_and_blocks_the_push
    with_repository do |repository, env, base, head|
      FileUtils.mkdir_p([File.join(repository, "scripts"), File.join(repository, ".githooks")])
      FileUtils.cp(SCANNER, File.join(repository, "scripts/scan-secrets.sh"))
      FileUtils.cp(INSTALLER, File.join(repository, "scripts/install-git-hooks.sh"))
      FileUtils.cp(HOOK, File.join(repository, ".githooks/pre-push"))
      _stdout, stderr, status = Open3.capture3(env, "bash", File.join(repository, "scripts/install-git-hooks.sh"), chdir: repository)
      assert status.success?, stderr
      FileUtils.rm_rf([File.join(repository, "scripts"), File.join(repository, ".githooks")])
      hook = File.join(repository, ".git/hooks/pre-push")
      input = "refs/heads/main #{head} refs/heads/main #{base}\n"
      stdout, stderr, status = Open3.capture3(env.merge("SCAN_EXIT" => "183"), hook,
                                            stdin_data: input, chdir: repository)
      refute status.success?
      refute_includes stdout + stderr, "SENSITIVE_TEST"
    end
  end

  def test_installer_preserves_existing_hooks
    with_repository do |repository, env, _base, _head|
      FileUtils.mkdir_p([File.join(repository, "scripts"), File.join(repository, ".githooks")])
      FileUtils.cp(SCANNER, File.join(repository, "scripts/scan-secrets.sh"))
      FileUtils.cp(INSTALLER, File.join(repository, "scripts/install-git-hooks.sh"))
      FileUtils.cp(HOOK, File.join(repository, ".githooks/pre-push"))
      hook = File.join(repository, ".git/hooks/pre-push")
      original = "#!/bin/sh\necho existing-hook\n"
      File.write(hook, original)
      _stdout, _stderr, status = Open3.capture3(env, "bash", File.join(repository, "scripts/install-git-hooks.sh"), chdir: repository)
      refute status.success?
      assert_equal original, File.read(hook)
    end
  end
end

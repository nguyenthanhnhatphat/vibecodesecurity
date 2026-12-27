class Vibecodesecurity < Formula
  include Language::Python::Virtualenv

  desc "Hybrid static + AI security scanner for web, SaaS, AI/MCP, and mobile APK/IPA apps"
  homepage "https://github.com/nguyenthanhnhatphat/vibecodesecurity"
  url "https://github.com/nguyenthanhnhatphat/vibecodesecurity/archive/refs/tags/v1.4.0.tar.gz"
  # Replace with the actual SHA256 after publishing the v1.4.0 GitHub release tarball:
  sha256 "REPLACE_WITH_RELEASE_TARBALL_SHA256"
  license "MIT"

  depends_on "python@3.12"

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match "vibecodesecurity 1.4.0", shell_output("#{bin}/vibecodesecurity version")
  end
end

class Flyssh < Formula
  desc "Portable SSH client with SOCKS, multi-hop, transfer GUI, gateway, and mosh"
  homepage "https://github.com/lovitus/flyssh"
  version "2.0.17"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/lovitus/flyssh/releases/download/v2.0.17/flyssh-2.0.17-darwin-arm64.tar.gz"
      sha256 "0a7105181655282d29abdfec6b38f8eb3fd19ae4f7b029e39201b6b2f4ef81d7"
    end

    on_intel do
      url "https://github.com/lovitus/flyssh/releases/download/v2.0.17/flyssh-2.0.17-darwin-amd64.tar.gz"
      sha256 "9109954e57e229b10f4bdb57eb1edf3843126a2e78d4129af6c6b80a44d5a0f3"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/lovitus/flyssh/releases/download/v2.0.17/flyssh-2.0.17-linux-arm64.tar.gz"
      sha256 "5a2c9f4bc8db8b324d4acd7fee4ed2becbfd925bcdb632b97d56479db107df62"
    end

    on_intel do
      url "https://github.com/lovitus/flyssh/releases/download/v2.0.17/flyssh-2.0.17-linux-amd64.tar.gz"
      sha256 "14cccd29761876d13efd36d00350be4752098fe062ba1071431bd6a5ebc2a656"
    end
  end

  def install
    bin.install Dir["flyssh-*"].first => "flyssh"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/flyssh --version")
  end
end

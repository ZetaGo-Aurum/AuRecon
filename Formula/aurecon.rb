# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
#
#   brew tap zetago-aurum/aurecon https://github.com/ZetaGo-Aurum/AuRecon
#   brew install aurecon
class Aurecon < Formula
  desc "Deep reconnaissance for web, network, WiFi, phone and people"
  homepage "https://github.com/ZetaGo-Aurum/AuRecon"
  url "https://github.com/ZetaGo-Aurum/AuRecon.git", tag: "v1.0.0"
  license any_of: ["GPL-3.0-or-later", :cannot_represent]
  head "https://github.com/ZetaGo-Aurum/AuRecon.git", branch: "main"

  depends_on "rust" => :build
  depends_on "python@3.14"

  def install
    python = Formula["python@3.14"].opt_bin/"python3.14"
    system "cargo", "install", *std_cargo_args(path: "engine", root: buildpath/"engines")
    # Fetches the Python libraries, each checked against its hash in packaging/requirements.txt.
    system python, "packaging/build.py", "folder", "--engines", "engines", "--machine", "bin", "--dist", "made"
    inreplace "made/folder/bin/aurecon", "#!/usr/bin/env python3", "#!#{python}"
    libexec.install Dir["made/folder/{bin,lib}"]
    bin.install_symlink libexec/"bin/aurecon"
    # macOS finds AuRecon under any spelling, Linux needs a second name.
    bin.install_symlink libexec/"bin/aurecon" => "AuRecon" if OS.linux?
    man1.install "made/folder/share/man/man1/aurecon.1.gz"
    bash_completion.install "made/folder/share/bash-completion/completions/aurecon"
    zsh_completion.install "made/folder/share/zsh/site-functions/_aurecon"
    fish_completion.install "made/folder/share/fish/vendor_completions.d/aurecon.fish"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/aurecon --version")
    assert_match "Toko Emas", shell_output("#{bin}/aurecon demo --scan")
  end
end

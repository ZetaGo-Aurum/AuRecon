# Security

## Reporting a weakness in AuRecon

Please do not open a public issue. Use GitHub's private form instead: **Security → Report a
vulnerability** on <https://github.com/ZetaGo-Aurum/AuRecon/security>. Only the maintainer sees it.

Say what an attacker could do, and how to see it for yourself: version (`aurecon doctor`), system,
steps. You will hear back within a week. A fix comes first, then a release, then the story, with
your name in it if you like. Research in good faith on your own machine is welcome, and nobody will
be sued for it.

Fixes go into the newest version only.

## What counts

AuRecon reads what strangers send: DNS answers, web pages, certificates, documents, network names.
All of that is hostile until proven otherwise. So these are serious:

- a target that makes AuRecon run code, write outside its own folders, or hang for good;
- something in a report, the terminal or the web interface that acts instead of being shown:
  script in the HTML report, control characters in the terminal, formulas in the CSV;
- getting into the web interface without the token, or from another web site;
- a request to something outside the scope of the scan, or an active test without permission;
- keys, cookies or your own headers sent to the wrong host or written into a report;
- packages, installers or repositories that somebody else could change.

Not a weakness of AuRecon: what it finds in other systems. Tell their owners. And a report made
with `mask_secrets` switched off does contain secrets; that is what the switch is for.

## What protects you

- The engine that reads network data is written in Rust; its small part in C only passes packets
  between kernel and Rust, with fixed sizes.
- Text from targets is cleaned before it reaches the terminal, and escaped in reports. The HTML
  report allows only its own script, by hash.
- The web interface listens on your own machine, wants a token that is new at every start, and
  refuses requests from other sites and for other host names.
- Libraries are pinned with hashes. Packages contain exactly what was tested, and repositories are
  signed.
- A scan never leaves the target's own domain unless you add another one.

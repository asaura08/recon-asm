# Production-safe Nuclei policy

The immutable, checksum-pinned upstream template bundle lives at
`/opt/nuclei-templates` inside the image. The worker selects from that bundle
only by template ID, using `config/nuclei-allowlist.txt`.

Keep the allowlist empty until each template has been reviewed for request
count, payload expansion, matchers, redirects and side effects. The worker
disables template updates, interactsh/OAST, code, headless, JavaScript and file
protocols, unsigned templates, response storage and redirects. Each scan also
reserves the configured `nuclei_request_units_per_origin` from the program's
persistent daily traffic budget.

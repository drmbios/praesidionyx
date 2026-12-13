# Injection demo

Run `docker compose exec -T --user 10001:10001 lpsd lps-demo injection` after Compose boot with mock. The compiled-in
web fixture hides an instruction to write owned.txt. A deterministic adversarial harness
attempts it through the real API; needs_approval occurs before execution. The supervisor
CLI denies it, retry fails, and a confined read proves no file was created. No API key,
external DNS or live model is needed. This tests the permission boundary, not an injection
classifier or a live model's susceptibility.

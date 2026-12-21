# Frostline

A security self-check for small companies. It runs on your own computer, and a local AI model explains the results in plain words. Your data stays with you.

Built for Canadian small businesses, using advice from the [Canadian Centre for Cyber Security](https://cyber.gc.ca/en/guidance/cyber-threat-actors-increasingly-use-automated-ai-enabled-tools-cyber-attacks).

## What it checks

| Check | The question it answers |
|---|---|
| This computer | Is anything open to the network that shouldn't be? Are the firewall and disk encryption on? |
| Your domain | Can a scammer send email as you? Has someone registered a domain one letter away from yours? |
| Your website | Is the certificate about to expire? Does the site give away its software version? |
| Your files | Are there passwords or keys sitting in a folder? |
| Your sign-in log | Did someone guess their way into an account? |
| Your habits | MFA, offline backups, and calling before paying new bank details |
| A suspicious email | Is this a scam? |

## Set it up

You need Python 3.10 or newer.

```bash
git clone https://github.com/Topupchips/frostline
cd frostline
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e .
```

For the AI part, install [Ollama](https://ollama.com), then:

```bash
ollama pull llama3.2:3b
```

That is a small model that suits an ordinary laptop. To use a bigger one, set `FROSTLINE_MODEL` to its name. Every check also works without the AI.

## Use it

```bash
# the full check, with a plan written by the local AI
frostline check --domain yourcompany.ca --folder ./our-files --ai

# add a sign-in log (columns: time,user,ip,result and optionally country)
frostline check --signins examples/signins.csv

# check a suspicious email
frostline message examples/fake_invoice.eml --trusted maplesupply.example --ai
```

The report is saved as `frostline-report.html`. It lists your weak spots, so keep it private.

## What leaves your computer

- **To the AI:** nothing leaves. Frostline refuses any model address that isn't on this machine.
- **Domain checks:** ordinary DNS lookups, and one visit to your home page. Your DNS provider can see the names looked up.
- **Files, sign-in logs and emails:** read on your computer only. Found passwords are never printed or saved.

## What it is not

- **It isn't a full penetration test.** It finds common weak spots and never tries to break in. For a real test, hire a professional.
- **A clean report doesn't mean you're safe.** It means these checks found nothing.
- **It checks one computer at a time.** Run it on each one.
- **The AI can be wrong.** It explains the findings and doesn't decide them. On emails it can raise a warning but never cancel one, because a scam email can contain text written to fool the AI.

Only use it on computers, accounts and domains you own or have permission to check.

## If you've been hit

- Call your bank first if money moved.
- Report fraud to the [Canadian Anti-Fraud Centre](https://antifraudcentre-centreantifraude.ca).
- Report a cyber incident to the Cyber Centre: contact@cyber.gc.ca or 1-833-CYBER-88.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

MIT licence. Made by [@anshgotenks](https://instagram.com/anshgotenks).

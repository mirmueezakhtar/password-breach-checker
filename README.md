# Password Check

**Live:** https://mirmueezakhtar.github.io/password-breach-checker/

Type a password and see how an attacker would look at it: which parts are known patterns, how long guessing takes in four situations, and whether it already appears in a leak. The page also makes new passwords and passphrases.

`Lahore@2024` passes most website rules (capital, symbol, digits, 11 characters). Here it is cut into *common password*, *@* and *year*, and falls in 12 seconds against a stolen bcrypt database.

## Is it safe to type a password here?

You should ask that about every such page.

- The strength check runs in your browser. No request is made.
- The leak check starts only when you press the button. It sends the first 5 of the 40 characters of the password's SHA-1 hash to [Have I Been Pwned](https://haveibeenpwned.com/Passwords). About a thousand different leaked hashes share those 5 characters, so the server can not tell which one you meant. This idea is called k-anonymity. The page shows you exactly what is sent.
- A Content Security Policy in `index.html` forbids connections to any other server.
- Nothing is stored, and there are no analytics.

You can read the code (about 300 lines without the word lists), or download the repo and run it with the network turned off.

## How strength is measured

Counting "has a capital, has a digit" says little. `strength.js` tries to find the cheapest way to build the password, the way cracking tools do:

1. Find every pattern in it: 9,800 most used passwords (with words common in Pakistan added), English words and first names, letters swapped for symbols (`p@ssw0rd`), words written backwards, keyboard rows, sequences, repeats, years, dates, phone numbers.
2. Give each pattern the number of guesses it needs. "Ahmed" is cheap, a year needs a few dozen tries.
3. Everything that is not a pattern counts as random characters.
4. Find the combination with the fewest guesses (dynamic programming).

The idea comes from Dropbox's [zxcvbn](https://github.com/dropbox/zxcvbn). This is my own smaller version, written to understand it.

| Situation | Guesses per second |
|---|---:|
| Login page with a limit on tries | 100 per hour |
| Login page without a limit | 100 |
| Stolen database with bcrypt | 100,000 |
| Stolen database with MD5 or SHA-1 | 100 billion |

## New passwords

Passphrases use the EFF word list, 7,776 words, 12.9 bits per word. Five words give 65 bits. Characters leave out `l`, `I`, `O`, `0` and `1`, which are easy to mix up. Random numbers come from `crypto.getRandomValues`, and values that would make some words more likely are thrown away.

## Limitations

- It knows English words and some names, but not every word in every language. A single Urdu word that is not in the list looks random to it. If the password means something to you, assume it is weaker than shown.
- `Tr0ub4dor&3` style words outside the list are overrated for the same reason.
- "Not in the known leaks" only means that nobody published it yet.
- The best advice is still a password manager and a second factor.

## Run and test

```bash
git clone https://github.com/mirmueezakhtar/password-breach-checker
cd password-breach-checker
python -m http.server 8000
node --test
```

## Word lists

- `data/eff-words.js`: [EFF long word list](https://www.eff.org/dice), CC BY 3.0 US
- `data/common-passwords.js`: from [SecLists](https://github.com/danielmiessler/SecLists), MIT, swear words removed
- `data/words.js`: from [google-10000-english](https://github.com/first20hours/google-10000-english), plus first names

## License

MIT for the code.

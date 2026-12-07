# dmarc-report-reader

Turns DMARC aggregate reports into a short summary you can actually read.

Once your domain has a DMARC record with a `rua=` address, Gmail, Outlook, Yahoo and others send you a daily report as a zipped XML file. Each one lists every server that sent email using your domain and whether it passed. They are useful, but nobody wants to read them raw.

This tool reads a folder of those files and tells you:

- how many messages were sent as your domain, and how many passed DMARC
- which servers sent them, with the ones failing at the top
- whether each server passed on DKIM, SPF or both

A failing server is usually one of two things: a service you use that has not been set up properly yet (a newsletter tool, a CRM, a booking system), or someone pretending to be you.

## Use it

Needs Python 3.9 or newer. No dependencies.

```
git clone https://github.com/ioank/dmarc-report-reader
cd dmarc-report-reader
python -m dmarc_report_reader path\to\reports
```

Point it at a folder, or at single files. It reads `.xml`, `.zip` and `.gz`, which covers the formats the big mailbox providers send.

Example output:

```
example.com  |  2 report(s)  |  06 Dec 2026 to 07 Dec 2026
58 messages, 50 passed DMARC (86.2%), 8 failed

  Sending server                             Msgs   Pass   Fail  DKIM  SPF
  198.51.100.7                                  5      0      5  no    no
  203.0.113.99                                  3      0      3  no    no
  192.0.2.10                                   50     50      0  ok    some
```

Options:

- `--domain example.com` counts only reports for one domain, if your folder has several
- `--resolve` looks up a hostname for each server, which often shows the service behind it
- `--csv` prints one row per server, to open in Excel or Google Sheets

## Safety

Report files come from outside, so the reader is careful with them. It refuses XML that declares entities (real reports never do), and it stops at 50 MB once a file is unpacked, so a malicious zip cannot fill your memory. If one file is broken, it skips that file and carries on.

## What it does not do

- It does not fetch reports from your mailbox. Save the attachments to a folder first.
- It does not tell you which service an IP belongs to, beyond the hostname lookup.
- No charts, history or alerts.

To check the DMARC, SPF and DKIM records themselves, use [email-dns-check](https://github.com/ioank/email-dns-check), or our free online [email health check](https://ioank.com/email-check).

## Tests

```
python -m unittest discover -s tests
```

The sample reports in `tests/samples` use documentation IP ranges and `example.com`.

## Licence

MIT. Made by [IOANK](https://ioank.com).

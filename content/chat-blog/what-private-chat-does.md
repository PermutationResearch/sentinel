---
title: What Private Chat does, and how
date: 2026-11-21
author: Private Chat
summary: A tour of what you can do in Private Chat, how a message travels from your browser to the model, and what each plan gives you each day.
---

## What you can do

Replies stream in as they are written, with headings, lists and code laid out as they should be. Turn on *Search the web* and the answer cites its sources by number; each number links to the page it came from, and the sources sit under the answer as cards you can open.

You can edit a question and send it again, ask for a new answer to the last one, or copy any question or answer in one click. Your conversations are saved in your browser, not encrypted on the device, and listed in the sidebar, where you can rename, pin or delete them, and Settings exports them all or deletes them all. You sign in with an emailed link or a passkey saved in your password manager, so there is no password to remember.

## How a message travels

1. Before anything is sent, your browser checks the hardware of the model provider's gateway. That confidential-computing hardware can prove what software it is running, and the page checks its signed report: the chip maker's signature, that the report is fresh, and that the software it measured is a release on a public list. **If any check fails, nothing is sent.**
2. Your browser then encrypts the message, sealing it to a key that only exists inside that hardware, so nothing on the way can read it. The gateway opens it there and hands it to the model, which runs in secure hardware of its own; the page cannot check that hand-over itself.
3. Our server passes the message on without being able to read it. While *Search the web* is off, **no part of our server receives chat text**; it only counts your prompts for the day.
4. The answer comes back the same way, encrypted until it reaches your browser.

All of this sealing and opening happens in your browser, and it is quick. We timed the chat's own encryption code in a browser on an Apple M4 Mac:

```chart
{
  "title": "Time your browser spends on encryption",
  "subtitle": "milliseconds, measured with the chat's own encryption code",
  "x": { "ticks": [0, 1, 2, 3, 4], "suffix": " ms", "decimals": 2 },
  "groups": [
    { "name": "Sealing your question", "rows": [
      { "label": "a 100-word question", "value": 0.0777, "range": [0.075, 0.0828] },
      { "label": "a 1,000-word question", "value": 0.2445, "range": [0.2406, 0.2875] },
      { "label": "10,000 words", "value": 1.9125, "range": [1.875, 3.4437] }
    ] },
    { "name": "Opening the answer", "rows": [
      { "label": "one streamed piece, 20 characters", "value": 0.0284, "range": [0.0274, 0.0409] },
      { "label": "a 100-word answer", "value": 0.0414, "range": [0.04, 0.0615] },
      { "label": "a 1,000-word answer", "value": 0.1602, "range": [0.157, 0.1758] }
    ] },
    { "name": "Once per message", "rows": [
      { "label": "make the key the answer is sealed to", "value": 0.024, "range": [0.0236, 0.041] }
    ] }
  ],
  "caption": "Chromium on an Apple M4, November 21, 2026 · bar = median of 30 samples · dots = fastest and slowest"
}
```

Sealing a 1,000-word question takes about a quarter of a millisecond, and each streamed piece of the answer opens in about three hundredths of one. **Encryption adds no wait you would notice.**

Click Encrypted at the top of the message box to see exactly what your browser checked, and what it could not check.

## What each plan gives you each day

Every plan includes the same privacy. Paid plans give you more prompts each day, and the same number of web searches.

```chart
{
  "title": "Prompts a day, by plan",
  "subtitle": "each plan gives the same number of web searches a day",
  "x": { "label": "price per month", "ticks": [0, 10, 20] },
  "y": { "max": 120, "step": 20, "label": "prompts a day" },
  "series": [{ "points": [[0, 10], [10, 50], [20, 100]] }],
  "labels": [
    { "x": 0, "text": "Free · 10" },
    { "x": 10, "text": "Plus · 50", "bold": true },
    { "x": 20, "text": "Pro · 100" }
  ],
  "caption": "Free $0, Chat Plus $10 and Chat Pro $20 a month. Prompts and searches reset every day."
}
```

## What leaves your browser

Your email address, if you sign in with one, and your daily counts. When you search the web, your message is the search: it goes through our server to a search service, **outside the encrypted path**. Payments for paid plans go through Stripe and are not linked to your chats. Deleting your account in Settings removes your email address and sign-in details; see How Private Chat keeps your chats private for what is kept and for how long.

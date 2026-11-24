---
title: How Private Chat keeps your chats private
date: 2026-11-21
author: Private Chat
summary: What is encrypted, what stays in your browser, the few things that do leave it, such as web searches and payments, and what deleting your account removes.
---

## Encrypted before it leaves your browser

When encryption is on, the page encrypts each message in your browser for the model provider's gateway, which runs inside verified secure hardware. Before anything is sent, the page checks a report from that hardware that it is genuine. **If the check fails, nothing is sent**, and the page says so. The status at the top of the message box reads Encrypted once the check has passed. The gateway opens your message inside its secure hardware and passes it to the model, which runs in secure hardware of its own. The page cannot check that last hand-over itself: click Encrypted to see what it checked and what it could not.

Our server passes the encrypted messages on. It cannot read them, and while *Search the web* is off, no part of the server receives chat text at all.

What our server does see is how long each sealed message is. The sealed text is written out in hex, which doubles its length, plus 120 characters for the one-time key, the nonce and the check that it was not altered:

```chart
{
  "title": "Your message, and what our server passes on",
  "subtitle": "length in characters, for a message in plain English",
  "x": { "label": "characters in your message", "ticks": [0, 2000, 4000, 6000] },
  "y": { "max": 14000, "step": 2000, "label": "characters" },
  "series": [
    { "name": "Sealed, as our server sees it", "labelAt": 3000, "points": [[0, 120], [3000, 6120], [6000, 12120]] },
    { "name": "Your message", "color": "#d6246e", "labelAt": 3000, "below": true, "points": [[0, 0], [3000, 3000], [6000, 6000]] }
  ],
  "band": { "from": 0, "to": 1, "text": "added by sealing" },
  "markers": [{ "x": 594, "text": "100 words" }],
  "labels": [{ "x": 5950, "series": 0, "text": "12,020" }, { "x": 5950, "series": 1, "text": "5,950" }],
  "caption": "From the chat's encryption code: sealed length = 2 × (message bytes + 60). Answers are sealed the same way."
}
```

So **our server can tell roughly how long a message is, but not what it says.**

## Your chats stay in this browser

Conversations are saved in the browser you used, **not on our servers**. You can export them, or delete one chat or all of them, from Settings. Signing in on another device starts with an empty list.

They are saved as plain text in that browser's storage, **not encrypted on your device**, so anyone who can open that browser profile could read them. Signing out does not remove them; on a shared computer, delete them from Settings when you are done.

## What does leave your browser

Signing in uses an emailed link or a passkey saved in your password manager, so we keep your email address and, for a passkey, only its public key. The server counts how many prompts and searches you have used today so it can apply your plan's daily limit; it counts them, it does not read them.

When you turn on *Search the web*, the message you send is also the search: its words go through our server to a search service that asks public search engines, **outside the encrypted path**. Our server does not keep them. The results come back to your browser and travel to the model encrypted, with your question. Paid plans go through Stripe, and your chats are not linked to your payment.

## Deleting your account

Settings, then Account, then Delete account removes your email address, passkeys, sign-in sessions, two-factor codes and any card saved at Stripe straight away, along with the chats saved in that browser. Cancel a paid plan first. The account's own activity record is erased 30 days later. Security logs keep only a random account number, never your email address, for up to two years. Stripe keeps past invoices. An account whose first sign-in link is never opened is removed after 7 days.

## In short

Your messages are opened only inside secure hardware that proves what it is running. We see that you have an account and how much you use it, and, only when you search the web, the words you search for.

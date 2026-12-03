Title: 251 Advisories in wolfSSL, the TLS Library Inside Billions of Devices
Date: 2026-12-03
Slug: wolfssl-251-advisories-review
Author: Mehrun P. Hunter and Shahriyar Jalayeri
Category: Security
Tags: wolfssl, tls, embedded, iot, cryptography, authentication, disclosure
Summary: We reviewed wolfSSL and published 251 advisories: 6 Critical, 40 High, 72 Medium and 133 Low. The standard build held up well. The serious problems were in the options device makers switch on, and almost none of the fixes are in a stable release yet.

wolfSSL is a TLS library for small devices. TLS is what encrypts a network connection and proves who is at the other end, and on servers and laptops that job usually belongs to OpenSSL. wolfSSL does it in a fraction of the space, small enough for a sensor, a modem or a car component, and that is why device makers choose it.

By wolfSSL's own count, its products secure more than 2 billion applications and devices, and there are over 5 billion copies in production. The company lists routers, IP phones, printers, card readers, cars, industrial automation, smart grid equipment, smart home hubs and databases among the places it runs. It does not name most of its customers, as a matter of policy. The public names include MySQL, its first major user, and the open source projects that bundle it: OpenWrt, curl, Mongoose and Ubuntu. Its published case studies cover Cinterion cellular modules, the INSTEON smart home hub, Sensity's networked LED lighting and Gesytec's temperature monitoring receivers.

A company can be running wolfSSL without having chosen it, because it arrives inside modules and products bought from someone else.

## What we have published lately

This is the largest batch we have released. Our advisory tracker at [pop.byteray.co.uk](https://pop.byteray.co.uk/) now holds 354 advisories across 11 projects, and nearly all of them are in the software underneath a product.

In the last few months that has meant 68 advisories in EDK II, the open source UEFI firmware, and [eight vulnerabilities in the U-Boot bootloader](https://blog.byteray.co.uk/blog/u-boot-security-announcement.html), most of them fixed in the 2026.10 release candidates. We published four in OP-TEE, the trusted execution environment used on Arm devices, and a flaw in lwIP's MQTT client that lets a malicious broker run code on the device that connects to it. There are smaller sets for InHand 5G modems, the EVerest electric vehicle charging stack, OpenBSD, MongoDB, Zabbix and curl. In October we wrote up [a single wolfSSL bug](https://blog.byteray.co.uk/blog/wolfssl-silabs-ecc-heap-overflow.html), in its support for Silicon Labs secure chips. It was one of the first findings from the review this post is about.

The tracker has grown enough that we added filters for vendor and severity, so you can pull up one project's advisories on their own.

## 251 advisories, and where they were

The wolfSSL set is 251 advisories: 6 Critical, 40 High, 72 Medium and 133 Low. Most of the testing was on wolfSSL 5.9.2.

A standard wolfSSL build, the kind you get with default settings on a Linux server, held up well. All six Critical findings and most of the High ones need an option that is switched off by default.

That is less reassuring than it sounds, because device makers rarely ship the default. wolfSSL is built to be tailored. You turn on support for your chip, pick a memory model that suits a small board, and add the OpenSSL compatibility layer so existing code keeps working. The serious bugs were in those options. So the question for anyone shipping wolfSSL is which options their build has on, and each advisory states the configuration it needs.

## Memory corruption before anyone has logged in

Five of the six Critical advisories are one mistake repeated in different parts of the handshake. On builds that use one of wolfSSL's alternative maths libraries and allow Diffie-Hellman keys larger than 4096 bits, wolfSSL worked out a shared key that was bigger than the space set aside for it. The excess, up to 512 bytes, was written over whatever sat next to it in memory.

This happens during the opening handshake, before either side has proved its identity. On a server, anyone who can reach the TLS port can trigger it, with no account and no certificate. We reproduced it as a crash. Whether an attacker can go from there to running code depends on the device, and we did not demonstrate that. The attacker cannot freely choose the bytes that get written, which makes it harder.

## Devices that all share the same random numbers

Encryption keys are secret only if the random numbers behind them cannot be predicted. For a list of embedded platforms where wolfSSL had no hardware random source to call, it compiled in a placeholder that hands back 0, 1, 2, 3 and so on.

<figure style="max-width: 820px; margin: 1.5rem auto;">
<img src="{attach}/attachments/wolfssl-test-seed.png" alt="Source excerpt from wolfSSL's random.c. A compiler warning reads: write a real random seed, just for testing now. Below it, a loop fills the seed buffer with the counter value." style="width: 100%; height: auto; display: block;">
<figcaption style="font-size: 0.9rem; color: #555; margin-top: 0.5rem; line-height: 1.45;"><strong>Figure 1.</strong> The placeholder in wolfSSL 5.9.2. The highlighted loop fills the random seed with a counting sequence, and the warning above it was the only signal to the person building the software.</figcaption>
</figure>

The build prints a warning and finishes. The device then works normally, and every key it generates is the same as on every other device built that way, after every reboot. Anyone with the public source code can calculate those keys. We built it and got identical output from two separate runs. This is the sixth Critical advisory.

Twelve High advisories cover a milder version of the same problem on specific platforms, including VxWorks 6.x, TI-RTOS, Zephyr, Nucleus and Microchip PIC32 builds without the hardware generator. There the seed comes from the clock, a tick counter or a generator that was never meant for cryptography, all of which an attacker can guess or narrow down.

A software update does not fully repair this one. If a product shipped with a weak seed, the keys it has already generated have to be treated as known and replaced. wolfSSL's fix for the placeholder makes the build stop with an error unless the integrator supplies a real random source or explicitly accepts the weak one.

## Getting in without the client certificate

Many device fleets and internal services use client certificates, so that only enrolled devices can connect. TLS also lets a returning client skip the full handshake by presenting a ticket from an earlier session. wolfSSL treated a valid ticket as proof that the client had been authenticated, and the ticket carried no record of whether a certificate had ever been checked.

<figure style="max-width: 820px; margin: 1.5rem auto;">
<img src="{attach}/attachments/wolfssl-ticket-auth.png" alt="Source excerpt from wolfSSL's tls.c. After a session ticket is accepted, a comment reads: SERVER: ticket is peer auth. The next line marks the peer as authenticated." style="width: 100%; height: auto; display: block;">
<figcaption style="font-size: 0.9rem; color: #555; margin-top: 0.5rem; line-height: 1.45;"><strong>Figure 2.</strong> The server code that accepts a session ticket in wolfSSL 5.9.2. The highlighted lines mark the client as authenticated because the ticket was valid.</figcaption>
</figure>

Where a server handed out tickets on a connection that did not require a certificate and accepted them on one that did, a client with no certificate could connect to the protected one. We reproduced this on TLS 1.2 and TLS 1.3. The server's own verification result read as success, so an application that trusted that result had no sign the check had been skipped.

A second finding affects servers that reuse a connection object for the next client instead of creating a new one. wolfSSL left part of the previous client's session behind. The next client could resume that session with no credentials at all, and the connection that followed was protected by keys that anyone watching the network could calculate. We found this one by reading the code and did not build an exploit for it.

## Encryption that repeats itself

Ciphers such as AES-GCM need a fresh one-time value for every message. If the value repeats, someone who captures the traffic can start recovering what was sent and can forge messages that pass as genuine.

We found six places where wolfSSL reused that value or set it to all zeros, while reporting success to the application. Five are in the OpenSSL compatibility interface, in its handling of AES-CCM, ARIA and SM4, and most of them show up when an application encrypts more than one message with the same cipher object. The sixth is in an optional multi-threaded mode, where data went out damaged and the application was told it had been sent.

wolfSSL's own TLS connections do not go through that compatibility interface, so the exposure is in applications that call it directly.

## The findings to look at first

The table lists the findings above and the other High ones we would check first. Each row links to an advisory with the affected configuration and the fix or workaround.

| Finding | What it allows | Advisory |
| --- | --- | --- |
| Oversized key exchange on builds with the alternative maths library | Memory corruption before authentication. Crash confirmed. | [BYTERAY-2026-0293](https://pop.byteray.co.uk/advisory/BYTERAY-2026-0293.html) to 0297 |
| Placeholder random seed | The same predictable keys on every device | [BYTERAY-2026-0298](https://pop.byteray.co.uk/advisory/BYTERAY-2026-0298.html) |
| Weak random seeds on twelve embedded platforms | Guessable keys | [BYTERAY-2026-0325](https://pop.byteray.co.uk/advisory/BYTERAY-2026-0325.html) to 0336 |
| Session ticket accepted in place of a client certificate | Access without a certificate | [BYTERAY-2026-0304](https://pop.byteray.co.uk/advisory/BYTERAY-2026-0304.html) |
| Leftover session on a reused server connection | Takeover of the previous client's session, with readable traffic | [BYTERAY-2026-0307](https://pop.byteray.co.uk/advisory/BYTERAY-2026-0307.html) |
| Repeated or all-zero value in authenticated encryption | Message recovery and forgery | [BYTERAY-2026-0319](https://pop.byteray.co.uk/advisory/BYTERAY-2026-0319.html) to 0324 |
| Server memory released to the wrong pool after a hostname switch | A remote crash and memory corruption, triggered by the hostname the client asks for | [BYTERAY-2026-0303](https://pop.byteray.co.uk/advisory/BYTERAY-2026-0303.html) |
| Session cache frees a session the application still holds | Use of freed memory when a client resumes a session | [BYTERAY-2026-0299](https://pop.byteray.co.uk/advisory/BYTERAY-2026-0299.html) |
| Certificate printing in C89 builds | A long name in a certificate overflows the stack of the program that prints it | [BYTERAY-2026-0308](https://pop.byteray.co.uk/advisory/BYTERAY-2026-0308.html) |
| Compressed record handling | A peer writes about 17 KB past a buffer. Fixed in 5.9.4. | [BYTERAY-2026-0337](https://pop.byteray.co.uk/advisory/BYTERAY-2026-0337.html) |
| Silicon Labs secure chip support | Memory corruption while a certificate is being read | [BYTERAY-2026-0220](https://pop.byteray.co.uk/advisory/BYTERAY-2026-0220.html) |

## What wolfSSL has done, and what is still open

We reported the findings to wolfSSL in the last ten days of September. Their engineers worked through them, and the first fix was merged eight days after our first report. Several of the fixes thank ByteRay in the commit message. A few of the issues wolfSSL had already found and was fixing when our report arrived. We list those as well, because devices in the field still run the affected versions.

We have since gone back through 71 of the advisories and compared each one with wolfSSL's current development code. Forty are fixed, and the tracker marks them Patched. That covers five of the six Critical findings and eleven of the High ones. Eight more are partly fixed. One of those is Critical, the key exchange flaw as it appears in wolfSSL's traffic inspection tool. Another 23 Medium and Low findings were still open when we checked on 3 December.

The other 180 advisories stay marked Disclosed until we have done the same check for each. wolfSSL has merged changes for some of those too, including the client certificate bypass and the reused connection finding, and we have not retested them yet.

The latest stable release, 5.9.4, came out on 25 September, before almost all of these fixes. Of the 40 we have confirmed, one is in 5.9.4 and the other 39 are only in the development branch. A product that follows stable releases does not have them yet.

## If you ship wolfSSL

These are the things to take to your engineering team.

- Find out where wolfSSL is, including inside modules and products you buy, and which version.
- Get the list of build options that are switched on and compare it with the advisories.
- Search your build logs for the phrase "write a real random seed". If it is there, plan to replace the keys those devices generated.
- If you use client certificates and session tickets together, keep separate ticket keys for endpoints with different rules until you have the fix.
- Decide whether to take the fixes from the development branch now or wait for the next stable release.

All 251 advisories are on pop.byteray.co.uk, and [this view](https://pop.byteray.co.uk/?vendor=wolfSSL) shows the wolfSSL set on its own.

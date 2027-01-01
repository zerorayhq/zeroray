# ZeroRay user guide

This guide is for people who use ZeroRay to open their organisation's internal applications. You need
nothing but a web browser: no VPN client and no plug-in.

Your administrator gives you two things: the address of the portal (for example
`https://portal.example.com/`) and your sign-in account at the organisation's identity provider. Names in
this guide such as `portal.example.com` are examples; use the ones your administrator gives you.

Contents:

1. [What you need](#1-what-you-need)
2. [Signing in](#2-signing-in)
3. [Two-step verification: authenticator app or security key](#3-two-step-verification-authenticator-app-or-security-key)
4. [The application list](#4-the-application-list)
5. [Web applications](#5-web-applications)
6. [Remote desktops and terminals (RDP, VNC, SSH, telnet)](#6-remote-desktops-and-terminals-rdp-vnc-ssh-telnet)
7. [Recorded sessions](#7-recorded-sessions)
8. [Your session and signing out](#8-your-session-and-signing-out)
9. [Language](#9-language)
10. [Troubleshooting](#10-troubleshooting)
11. [Privacy and good practice](#11-privacy-and-good-practice)
12. [Requesting time-limited access](#12-requesting-time-limited-access)

## 1. What you need

- A current version of **Chrome, Edge, Firefox or Safari**, on a computer, tablet or phone. Screens from
  360 pixels wide are supported.
- Cookies and JavaScript enabled for the portal and the application addresses. ZeroRay sets only the
  cookies it needs to keep you signed in.
- Your user name and password at your organisation's identity provider, and the second factor your
  organisation requires (an authenticator app or a security key).

ZeroRay checks every access against your organisation's rules. These rules can depend on who you are and
your groups, the time, your location, your network, your browser and operating system, and whether you used
two-step verification. That is why an application can be available at one time or place and not at another.

## 2. Signing in

1. Open the portal address in your browser.
2. Depending on how your organisation set up ZeroRay, one of the following happens:
   - **One sign-in method.** The portal sends you straight to your organisation's sign-in page.
   - **Several sign-in methods.** The portal asks for your **work email**. Enter it and select **Continue**; the
     portal picks the right sign-in method for your address. You can also choose a method from the list
     (**Sign in with ...**).
3. Sign in at your organisation's sign-in page with your user name and password, then confirm with your second
   factor (section 3).
4. You come back to the portal and see your applications.

If you opened a bookmarked application address (for example `https://wiki.example.com/`) while you were not
signed in, you are sent through the same sign-in and then straight on to that application.

ZeroRay never sees or stores your password. It is entered only at your organisation's identity provider.

## 3. Two-step verification: authenticator app or security key

Most organisations require a second factor in addition to the password. The sign-in pages belong to your
identity provider (for example Keycloak or Microsoft Entra ID), so the exact screens depend on it. With the
Keycloak setup that ZeroRay ships for tests and demos, it works as follows.

### First sign-in: register a security key

By default, the Keycloak setup asks for a hardware security key (WebAuthn / FIDO2, for example a YubiKey).

1. Sign in with the initial password your administrator gave you. You may be asked to choose a new password.
2. The sign-in page asks you to register a security key. Insert or tap the key when the browser asks, and give
   it a name.

From then on, every sign-in asks for your password and the security key.

### Without a security key: an authenticator app

If you have no security key, ask your administrator to switch you to an authenticator app (in Keycloak they give
you the realm role `zeroray-totp`; some installations use the app by default). The first sign-in then asks for a
code instead:

1. Install an authenticator app (TOTP) on your phone, for example FreeOTP, Google Authenticator, Microsoft
   Authenticator or the password manager you already use.
2. Sign in with your password. The sign-in page shows a QR code. Scan it with the app. The app now shows a
   six-digit code that changes every 30 seconds.
3. Type the current code into the sign-in page and, if asked, a name for the device. Select **Submit**.

From then on, every sign-in asks for your password and the current code from the app.

The sign-in in which you register the key or set up the app already counts as two-step verification:
applications that require it open right away.

### Optional: a second kind of factor

The second step accepts either a security key or a code from an authenticator app. To add the other kind as a
backup:

1. Open your identity provider's account page (in Keycloak: `https://<keycloak host>/realms/<realm>/account`,
   your administrator gives you the exact link) and sign in.
2. Go to **Account security**, then **Signing in**, and select **Set up security key** or **Set up
   authenticator application**.
3. Follow the steps on the page.

At the next sign-in you can choose either. Some applications may require one kind specifically; your
administrator tells you if that is the case.

### Lost phone or key

You cannot reset the second factor yourself. Contact your administrator: they can remove the old device at the
identity provider so that you can set up a new one at the next sign-in. Report a lost security key at once.

## 4. The application list

After signing in you see **Applications**: every application you are allowed to open **right now**. An
application you are not allowed to use is not shown at all.

- Each tile shows the name, a short description and the kind: **Web application**, **Remote desktop (RDP)**,
  **Remote desktop (VNC)**, **Terminal (SSH)** or **Terminal (Telnet)**.
- **Recorded** marks an application whose sessions are recorded (section 7).
- **Access until <time>** marks an application you can open because an approver granted you time-limited
  access (section 12).
- Use **Search applications** to filter the list by name or description.
- Select a tile to open the application.

When you open an application, ZeroRay checks your access again. You may see:

- **Opening ...**: the check is running.
- **Waiting for approval**: the rules ask an external system for an additional check. The page continues on
  its own; you do not need to reload it. When the check allows access, you land on the page you asked for,
  including a bookmarked or linked address deep inside the application.
- **Access denied**: the rules do not allow access under the current conditions. The page names the reason
  (see section 10) and shows a **request ID** for your administrator.

## 5. Web applications

A web application opens in the same browser tab at its own address, for example `https://wiki.example.com/`.
You use it as usual. Use the browser's back button or the portal address to return to the application list.

- You can bookmark the application address. Opening the bookmark later signs you in if needed and takes you
  to the application.
- Each application may still ask for its own login, depending on how it is set up.
- ZeroRay checks your access continuously. If the rules change or your session ends while you work, the
  application stops answering and shows an ZeroRay page that tells you what happened.

## 6. Remote desktops and terminals (RDP, VNC, SSH, telnet)

Remote desktops (Windows RDP, VNC) and terminals (SSH, telnet) open inside the portal, in the browser tab.

### Connecting

The status line shows the progress: **Opening the connection**, **Checking access**, **Connecting to the
target**, **Connected**.

If the application asks for your credentials, a dialog **Sign in to the target** appears. Enter the user
name and password (and, for Windows, the domain) of the target system. They go only to the target system and
are not stored by ZeroRay. Some applications are set up with stored credentials, so you are signed in to
the target without a prompt.

### The toolbar

Depending on what your administrator allows for the application, the toolbar above the screen offers:

| Button | What it does |
| --- | --- |
| **Ctrl+Alt+Del** | Sends Ctrl+Alt+Del to a remote desktop (RDP and VNC). Your own computer does not see it. |
| **Keyboard** | Shows an on-screen keyboard, useful on tablets and phones. Its layout is German when the portal language is German and US English otherwise. |
| **Clipboard** | Opens the shared clipboard. Text copied in the session appears there. To paste text into the session, put it in the field and select **Send to session**. |
| **Upload file** | Sends a file from your computer to the target. |
| **Files from the session** | Files the target sends you appear as links that you can download. Very large files are refused. |
| **Close session** | Ends the remote session. |

Clipboard and file transfer are **off** unless your administrator turned them on for the application. If you
do not see the buttons, they are not allowed for this application.

Click into the remote screen first so that your keystrokes go to the session.

### When the session ends

When a session ends, the portal shows **Session ended** with the reason, for example:

- *The session was closed because it was idle for too long.* Remote sessions end after a period without input.
- *Access to this application was withdrawn or your session was ended.* An administrator ended the session or
  the rules no longer allow access.
- *The target system cannot be reached right now.* The target is down or not reachable from its network.
- *The connection was lost.* Your network dropped.

Where it makes sense, **Connect again** opens the application again. This runs the access check (and the
recording notice) again.

## 7. Recorded sessions

Your organisation can record remote desktop and terminal sessions for security and compliance. Web
applications are not recorded.

- Before a recorded session starts, the portal shows **This session will be recorded** with your
  organisation's notice. Read it and select **Accept and continue** to proceed, or **Cancel** to go back.
- During the session, a **Recording** indicator is visible all the time.
- If the application's recording mode is *on* and recording fails, the indicator changes to **Recording
  interrupted** and the session continues.
- If recording is *required* and it fails, the session does not start or ends. You see: *The session was
  closed because it must be recorded and the recording failed.*

Only authorised auditors and administrators can view recordings, and every viewing is itself logged.

## 8. Your session and signing out

Open the account menu (**Account and session**) at the top of the portal. It shows:

- **Signed in as**: your name.
- **Signed in at**: when you signed in.
- **Ends when idle at**: your session ends if you do nothing until this time (by default 30 minutes of
  inactivity).
- **Ends at the latest at**: your session ends at this time even if you are active (by default 10 hours
  after signing in).
- **Applications in this session**: the applications you opened, with **Open now** for the ones still open.

**Sign out** ends your portal session **and every application session** opened through it, in all tabs.
Always sign out when you finish, in particular on a shared computer. Closing the browser is not enough.

## 9. Language

The portal is available in English, German (Deutsch), Italian (Italiano), Russian (Русский), Bulgarian
(Български), Czech (Čeština) and Romanian as used in Moldova (Română (Moldova)).

The portal starts in your browser's preferred language when it is one of these, and in English otherwise.
To change it, use the **Language** selector. The portal remembers your choice in this browser.

The sign-in pages of your identity provider and the applications themselves have their own language
settings. The recording notice is shown in German when the portal language is German and in English
otherwise.

## 10. Troubleshooting

When you contact your administrator, give them the **request ID** shown on the page, the time, and the name
of the application.

| What you see | What it means and what to do |
| --- | --- |
| **No applications are available to you right now.** | No rule currently allows you any application. Rules can depend on time, location, network or device. Check with your administrator. |
| An application you used before is missing | The rules no longer allow it under the current conditions (for example outside working hours or from another country). |
| **Access denied** - *A policy denies access under the current conditions.* | The rules exist but your situation does not match them (group, time, location, network, browser, two-step verification). Try again from your usual place or device, or after signing in with two-step verification. |
| **Access denied** - *Your sign-in did not use a second factor.* | The application requires two-step verification, but your sign-in used only the password. This happens, for example, when the identity provider reused an earlier sign-in that had no second factor. Select **Sign in again** and confirm with your security key or one-time code; afterwards you return to the page you asked for. If you opened the application directly, go back to the portal and open it from there to get the button. |
| *The identity provider did not ask you to sign in again.* | ZeroRay asked for a new sign-in, but the identity provider reused your earlier one. Close the browser, open the portal again and sign in with your second factor. If it repeats, contact your administrator. |
| **Access denied** - *No policy grants access to this application.* / *The access policy of this application is invalid.* / *This application is disabled.* | A configuration problem on the administrator's side. Contact your administrator with the request ID. |
| **Access denied** - *An additional check did not confirm access in time.* | The external approval did not answer. Try again later. |
| **Access denied** - *Your connection changed since you signed in.* | For your protection, your session is tied to your network address and browser. Switching networks (for example from Wi-Fi to mobile data, or connecting a VPN) ends access. Sign in again. |
| *The sign-in link was opened in another browser or its sign-in data is missing.* | You opened an application link in a different browser or private window than the one you signed in with. Open the application from the portal in the same browser. |
| *The link to the application expired.* | Open the application again from the portal. |
| *Signing in did not succeed.* | The identity provider did not complete the sign-in. Try again; if it repeats, contact your administrator. |
| *No sign-in method is configured.* / *No sign-in method matches this address.* | Choose a method from the list, or contact your administrator. |
| *Too many attempts.* | Wait a minute before trying again. |
| *The server could not be reached.* | Check your internet connection. If others have the same problem, the service may be down. |
| The authenticator code is rejected | Check that your phone's clock is set automatically. Use the current code, not one that is about to expire. |
| The session ends unexpectedly | You were idle too long, reached the maximum session time, switched networks, or an administrator ended it. Sign in again. |
| A remote session shows *The target system cannot be reached right now.* | The target is down or its network is unreachable. Try again later and tell your administrator if it persists. |
| A remote session shows *Too many connection attempts in a short time.* | You opened applications very often in a short time. Wait a few seconds and choose **Connect again**. |
| Keys such as Ctrl+Alt+Del or Windows shortcuts go to your own computer | Use the **Ctrl+Alt+Del** button or the on-screen **Keyboard**. |
| Paste does not work in a remote session | Use the **Clipboard** panel. If it is not there, clipboard is not allowed for this application. |
| The browser warns about the certificate | Do not continue. Contact your administrator: in production, ZeroRay uses trusted certificates. |

## 11. Privacy and good practice

- ZeroRay logs every sign-in, every access decision and every application session (who, when, which
  application, from which address) for security purposes. Recorded applications also keep a recording of the
  remote session.
- Only enter your password on your organisation's sign-in page. ZeroRay itself never asks for it.
- Never share your authenticator codes, security key or sign-in links.
- Sign out when you finish and lock your device when you leave it.
- Report a lost phone or security key, and anything that looks wrong, to your administrator at once.

## 12. Requesting time-limited access

Your organisation may let you ask for access to some applications for a limited time. If it does, the list of
applications has **Request access** and **My requests**.

1. Select **Request access**. The page lists only the applications you may request; if it says there are none,
   ask your administrator.
2. Choose the application and a **Duration**: one of the offered times or **Other duration** in whole minutes,
   from 15 minutes up to the maximum the page shows.
3. Explain in **Justification** why you need access, for example with a ticket number. Do not enter passwords
   or other secrets: approvers see the text, and it is kept in the audit log.
4. Select **Send request**. The request appears under **My requests** as *Waiting for a decision*, with the time
   by which it must be decided (usually 24 hours); after that it shows *Expired without a decision*.

Approvers see your request in their admin console; you get no email. Check **My requests** for the decision and
the approver's comment. While a request is waiting you can **Cancel** it.

When it is approved, access starts at once and lasts for the approved time, which may be shorter than you asked
for. The application appears in your list with **Access until <time>**. The usual rules still apply while you
use it: for example two-step verification, office hours or network locations your organisation requires. If the
application shows **Access denied** although you have an approved request, one of those conditions is not met
right now.

Access ends on its own at the shown time, and an administrator can end it earlier; open sessions to the
application end within a few seconds. You cannot extend access or start it later: send a new request when you
need access again. The **Access denied** page has no request button; use **Request access** in the list of
applications.

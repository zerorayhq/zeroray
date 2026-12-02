# Applications

An application is an internal web or remote-desktop target that users reach through the gateway.

- **System Administrators** define where an application points: address, protocol and ray group.
- **Policy Administrators** assign the policy that decides who may use it.
- An application without an allowing policy is unreachable and invisible to users (default deny).
- For RDP, VNC, SSH and telnet you can set the recording mode: off, on or required. In mode *required* a session that cannot be recorded does not start.

Changing the target host clears stored application credentials.

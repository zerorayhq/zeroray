// Security key (WebAuthn) sign-in in Chromium and Edge with a virtual
// authenticator over the Chrome DevTools Protocol. The credential comes from
// the secrets file or from the state file (a key the tour registered itself
// on a first sign-in); its private key is imported into the authenticator
// for each sign-in, so the test accounts stay enrolled across runs.
//
// The signature counter starts at the current Unix time: it must grow from
// sign-in to sign-in (the identity provider rejects a counter that does not
// increase, as a cloned key), and the clock grows without any state.
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { CDPSession, Page } from '@playwright/test';
import { stateDir } from './paths';
import type { WebAuthnCredential } from './secrets';

const stateFile = () => join(stateDir, 'webauthn.json');

function toBase64(v: string): string {
  const s = v.replace(/-/g, '+').replace(/_/g, '/');
  return s + '='.repeat((4 - (s.length % 4)) % 4);
}

function readState(): Record<string, WebAuthnCredential> {
  if (!existsSync(stateFile())) return {};
  return JSON.parse(readFileSync(stateFile(), 'utf8')) as Record<string, WebAuthnCredential>;
}

function writeState(state: Record<string, WebAuthnCredential>): void {
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  writeFileSync(stateFile(), JSON.stringify(state, null, 2) + '\n', { mode: 0o600 });
  chmodSync(stateFile(), 0o600);
}

/** The credential to use for username: one the tour registered earlier wins over the secrets file. */
export function storedCredential(username: string, fromSecrets: WebAuthnCredential | undefined): WebAuthnCredential | undefined {
  return readState()[username] ?? fromSecrets;
}

export class VirtualKey {
  private constructor(
    private readonly cdp: CDPSession,
    private readonly authenticatorId: string,
  ) {}

  /** Adds a USB security key (no user verification, like the YubiKeys in use) to page's browser tab. */
  static async attach(page: Page, credential: WebAuthnCredential | undefined): Promise<VirtualKey> {
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('WebAuthn.enable', { enableUI: false });
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2',
        transport: 'usb',
        hasResidentKey: true,
        hasUserVerification: false,
        automaticPresenceSimulation: true,
      },
    });
    const key = new VirtualKey(cdp, authenticatorId);
    if (credential) {
      await cdp.send('WebAuthn.addCredential', {
        authenticatorId,
        credential: {
          credentialId: toBase64(credential.credential_id),
          isResidentCredential: Boolean(credential.user_handle),
          rpId: credential.rp_id,
          privateKey: toBase64(credential.private_key),
          userHandle: credential.user_handle ? toBase64(credential.user_handle) : undefined,
          signCount: Math.max(credential.sign_count ?? 0, Math.floor(Date.now() / 1000)),
        },
      });
    }
    return key;
  }

  /**
   * Saves the authenticator's credential for username when the identity
   * provider had the tour register a new key (first sign-in of a fresh account).
   */
  async persistIfNew(username: string, known: WebAuthnCredential | undefined): Promise<boolean> {
    const { credentials } = await this.cdp.send('WebAuthn.getCredentials', { authenticatorId: this.authenticatorId });
    const fresh = credentials.find((c) => !known || toBase64(known.credential_id) !== c.credentialId);
    if (!fresh) return false;
    const state = readState();
    state[username] = {
      credential_id: fresh.credentialId,
      private_key: fresh.privateKey,
      rp_id: fresh.rpId ?? '',
      user_handle: fresh.userHandle,
      sign_count: fresh.signCount,
    };
    writeState(state);
    return true;
  }
}

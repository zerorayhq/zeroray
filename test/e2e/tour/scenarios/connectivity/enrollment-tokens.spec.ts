// connectivity.enrollment-tokens (FR-CON-02, NFR-SEC-03): a token is shown
// once, with the CA pin the ray takes (ZERORAY_ENROLLMENT_CA_FINGERPRINTS,
// ADR-0094), and can be deleted.
import { expect, feature } from '../../framework';

feature('connectivity.enrollment-tokens', async ({ admin, name, step, cleanup }) => {
  const a = await admin('system-admin');
  const group = await a.api.create<{ id: string }>('/ray-groups', { name: name('enroll-group') });
  cleanup('delete ray group', () => a.api.remove(`/ray-groups/${group.id}`));
  const description = name('enroll-token');
  const { token, pinLine, pinCopyName, detailPin } = await step(1, async () => {
    await a.ui.create('enrollment-tokens', { ray_group_id: group.id, description }, { token: true });
    // The dialog shows the ray setting for the CA pin next to the token (ADR-0094, #430).
    const pin = a.ui.page.getByTestId('ca-pin-ray');
    await expect(pin).toBeVisible();
    const pinLine = await pin.inputValue();
    const pinCopyName = (await a.ui.page.getByTestId('ca-pin-ray-copy').getAttribute('aria-label')) ?? '';
    const token = await a.ui.takeIssuedToken();
    // The pin is public and stays on the token's page.
    const detailPin = await a.ui.page.getByTestId('ca-pin-detail').innerText();
    return { token, pinLine, pinCopyName, detailPin };
  });
  const id = a.ui.idFromUrl('enrollment-tokens');
  cleanup('delete enrollment token', () => a.api.remove(`/enrollment-tokens/${id}`));
  const stored = await a.api.get<{ state: string; use_count: number; ca_fingerprints?: string[] }>(`/enrollment-tokens/${id}`);
  await step(2, () => a.ui.deleteCurrent('enrollment-tokens'));
  await step('expect', async () => {
    expect(token.length).toBeGreaterThan(20);
    expect(stored.state).toBe('active');
    expect(stored.use_count).toBe(0);
    expect(JSON.stringify(stored)).not.toContain(token);
    // The roots the ray pins (ADR-0094): the current root, then a published one.
    expect(stored.ca_fingerprints?.length ?? 0).toBeGreaterThanOrEqual(1);
    expect(stored.ca_fingerprints?.length ?? 0).toBeLessThanOrEqual(2);
    for (const fp of stored.ca_fingerprints ?? []) expect(fp).toMatch(/^[0-9a-f]{64}$/);
    // The UI shows them in the form the ray reads (cmd/ray/README.md), with a labelled copy button.
    expect(pinLine).toBe(`ZERORAY_ENROLLMENT_CA_FINGERPRINTS=${(stored.ca_fingerprints ?? []).join(',')}`);
    expect(detailPin.trim()).toBe(pinLine);
    expect(pinCopyName).not.toBe('');
    const after = await a.api.raw('GET', `/enrollment-tokens/${id}`);
    if (after.status() === 200) expect(((await after.json()) as { state: string }).state).toBe('revoked');
    else expect(after.status()).toBe(404);
  });
});

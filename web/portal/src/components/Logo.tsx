// ZeroRay mark: a ring crossed by a cyan-to-violet ray (docs/brand/).
export function Logo({ size = 28 }: { size?: number }) {
  return (
    <svg className="logo" width={size} height={size} viewBox="21.5 360 520 520" aria-hidden="true" focusable="false">
      <defs>
        <linearGradient id="zr-logo-ray" gradientUnits="userSpaceOnUse" x1="66" y1="717" x2="497" y2="504">
          <stop offset="0" stopColor="#00F0FF" />
          <stop offset="0.5" stopColor="#6A7CFE" />
          <stop offset="1" stopColor="#C400F5" />
        </linearGradient>
      </defs>
      <circle cx="278.8" cy="620.1" r="111.2" className="logo-ring" />
      <path d="M66 717L280 600L497 504L280 633Z" fill="url(#zr-logo-ray)" />
    </svg>
  );
}

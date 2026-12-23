import { ThemeSwitcher } from "../components/ThemeSwitcher";

// AppearanceSection is the Settings home of the theme choice (the top bar has
// the same control). The choice is stored in this browser only.
export function AppearanceSection() {
  return (
    <section aria-labelledby="appearance-heading" className="space-y-4">
      <div>
        <h2 id="appearance-heading" className="text-[15px] font-semibold text-text">Appearance</h2>
        <p className="mt-1 text-[13px] leading-relaxed text-text-3">
          Choose a theme for this browser. System follows your operating system: Dark when it
          prefers dark, Light · Neutral otherwise.
        </p>
      </div>
      <div className="glass rounded-card p-4">
        <div className="mb-2 text-[11px] font-medium uppercase tracking-wider text-text-3">Theme</div>
        <ThemeSwitcher labels />
      </div>
    </section>
  );
}

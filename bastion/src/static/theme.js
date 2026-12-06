// Bootstrap has a dark theme but does not follow the system's setting by itself. Loaded in the
// head, so a page is never drawn in the wrong one first.
(() => {
    const dark = matchMedia('(prefers-color-scheme: dark)');
    const apply = () => {
        const theme = dark.matches ? 'dark' : 'light';
        document.documentElement.dataset.bsTheme = theme;
        // Parts inside something with its own theme, such as a menu in the green bar.
        for (const part of document.querySelectorAll('[data-follow-theme]')) {
            part.dataset.bsTheme = theme;
        }
    };
    apply();
    document.addEventListener('DOMContentLoaded', apply);
    dark.addEventListener('change', apply);
})();

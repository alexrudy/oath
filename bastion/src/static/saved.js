// A page that just saved something is reached with ?saved=1. Say so once, and drop the
// parameter so a reload does not repeat it.
(() => {
    const url = new URL(location.href);
    if (!url.searchParams.has('saved')) return;
    url.searchParams.delete('saved');
    history.replaceState(null, '', url);
    bootstrap.Toast.getOrCreateInstance(document.getElementById('saved-toast'), {delay: 4000}).show();
})();

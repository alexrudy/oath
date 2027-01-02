// The audit log is rendered in UTC. Show it in the reader's time zone, which moves some
// entries to another day, so the days are grouped again here.
(() => {
    const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
    // The dates of the filter are days where the reader is.
    const field = document.getElementById('audit-tz');
    if (field) field.value = zone;

    const log = document.getElementById('audit-log');
    if (!log) return;

    const clock = new Intl.DateTimeFormat('en-GB', {hour: '2-digit', minute: '2-digit', hourCycle: 'h23'});
    const day = new Intl.DateTimeFormat('en-GB', {weekday: 'long', day: 'numeric', month: 'long', year: 'numeric'});
    const short = new Intl.DateTimeFormat('en-GB', {day: 'numeric', month: 'long'});
    const full = new Intl.DateTimeFormat('en-GB', {dateStyle: 'full', timeStyle: 'long'});
    const heading = log.querySelector('h3');
    const list = log.querySelector('ul');

    const days = [];
    for (const entry of log.querySelectorAll('.audit-entry')) {
        const time = entry.querySelector(':scope > time');
        const at = new Date(time.dateTime);
        time.textContent = clock.format(at);
        time.title = full.format(at);

        const arrived = entry.querySelector('.audit-arrived');
        if (arrived) {
            const then = new Date(arrived.dateTime);
            const date = day.format(then) === day.format(at) ? '' : `${short.format(then)} `;
            arrived.textContent = date + clock.format(then);
            arrived.title = full.format(then);
        }

        const date = day.format(at);
        if (days.at(-1)?.date !== date) days.push({date, entries: []});
        days.at(-1).entries.push(entry);
    }

    log.replaceChildren(...days.flatMap(({date, entries}) => {
        const title = heading.cloneNode();
        title.textContent = date;
        const items = list.cloneNode();
        items.append(...entries);
        return [title, items];
    }));
    document.getElementById('audit-zone').textContent = zone;
})();

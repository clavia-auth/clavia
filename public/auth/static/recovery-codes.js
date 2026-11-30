// The recovery codes, on the one occasion they are shown: the second module this origin runs
// (docs/design/passkeys.md §8 for the rule it follows).
//
// It decides nothing and writes no HTML, which is what lets the page run under Trusted Types with no
// policy: it reads the codes the server already printed, and hands them to the clipboard or to a file.
// Its two buttons stay hidden until it runs, so a browser without script sees the page as it is — the
// codes, to select and copy by hand.

const list = document.querySelector('[data-codes]');
const copy = document.querySelector('[data-codes-copy]');
const download = document.querySelector('[data-codes-download]');

const codes = list === null
  ? ''
  : [...list.querySelectorAll('li')].map((item) => item.textContent.trim()).join('\n') + '\n';

if (codes !== '' && copy !== null && navigator.clipboard !== undefined) {
  copy.hidden = false;
  copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(codes);
      copy.textContent = copy.dataset.copied;
    } catch {
      // Refused (no permission, no clipboard): the codes are on the page to copy by hand.
    }
  });
}

if (codes !== '' && download !== null) {
  download.hidden = false;
  download.addEventListener('click', () => {
    const file = URL.createObjectURL(new Blob([codes], { type: 'text/plain;charset=utf-8' }));
    const link = document.createElement('a');
    link.href = file;
    link.download = download.dataset.filename;
    link.click();
    URL.revokeObjectURL(file);
  });
}

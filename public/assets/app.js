(function () {
    'use strict';

    document.querySelectorAll('.password-toggle').forEach(function (button) {
        button.addEventListener('click', function () {
            var input = document.getElementById(button.getAttribute('data-target'));
            if (!input) return;

            var show = input.type === 'password';
            input.type = show ? 'text' : 'password';

            button.querySelector('.eye-open').classList.toggle('is-hidden', show);
            button.querySelector('.eye-closed').classList.toggle('is-hidden', !show);
            button.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
            input.focus();
        });
    });

    var copyButton = document.getElementById('copy-btn');
    var link = document.getElementById('generated-link');
    if (!copyButton || !link) return;

    function showCopied() {
        var copyIcon = copyButton.querySelector('.copy-icon');
        var checkIcon = copyButton.querySelector('.check-icon');

        copyIcon.classList.add('is-hidden');
        checkIcon.classList.remove('is-hidden');
        copyButton.setAttribute('aria-label', 'Copied');

        window.setTimeout(function () {
            copyIcon.classList.remove('is-hidden');
            checkIcon.classList.add('is-hidden');
            copyButton.setAttribute('aria-label', 'Copy protected link');
        }, 1700);
    }

    function fallbackCopy(text) {
        var area = document.createElement('textarea');
        area.value = text;
        area.setAttribute('readonly', '');
        area.className = 'is-hidden';
        document.body.appendChild(area);
        area.classList.remove('is-hidden');
        area.select();
        try {
            if (document.execCommand('copy')) showCopied();
        } catch (err) { /* ignore */ }
        document.body.removeChild(area);
    }

    copyButton.addEventListener('click', function () {
        var text = link.textContent || '';
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(showCopied).catch(function () {
                fallbackCopy(text);
            });
        } else {
            fallbackCopy(text);
        }
    });
})();

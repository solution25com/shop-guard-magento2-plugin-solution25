define([], function () {
    'use strict';

    var PREFIX = '#guard25-key=';
    var KEY = /^S25MG[0-9A-Z]{24}$/;

    function clean(value) {
        return String(value || '').replace(/^\s+|\s+$/g, '').toUpperCase();
    }

    function isKey(value) {
        return KEY.test(clean(value).replace(/[\s-]+/g, ''));
    }

    function takeKeyFromAddress() {
        var hash = window.location.hash || '';
        var raw;

        if (hash.indexOf(PREFIX) !== 0) {
            return null;
        }
        if (window.history && typeof window.history.replaceState === 'function') {
            window.history.replaceState(window.history.state, document.title, window.location.pathname + window.location.search);
        }
        raw = hash.slice(PREFIX.length);
        try {
            raw = decodeURIComponent(raw);
        } catch (e) {
            return '';
        }

        return clean(raw).slice(0, 48);
    }

    function setup(form) {
        var input = form.querySelector('input[name="license_key"]');
        var box = form.querySelector('input[name="consent"]');
        var consent = form.querySelector('[data-g25-consent]');
        var button = form.querySelector('[type="submit"]');
        var reveal = form.hasAttribute('data-g25-reveal');

        function update() {
            var ready;

            if (reveal && consent && input) {
                consent.hidden = input.value === '' && !(box && box.checked);
                if (box) {
                    // A hidden required box cannot show the browser's message; an empty key is not sent anyway.
                    box.required = !consent.hidden;
                }
            }
            if (button) {
                ready = (!input || isKey(input.value)) && (!box || box.checked);
                button.setAttribute('data-ready', ready ? 'true' : 'false');
                button.setAttribute('aria-disabled', ready ? 'false' : 'true');
            }
        }

        form.addEventListener('input', update);
        form.addEventListener('change', update);
        // A second click while the first submit is on its way sends nothing (a cancelled confirm does not count).
        form.addEventListener('submit', function (event) {
            if (form.getAttribute('data-g25-sent') === '1') {
                event.preventDefault();
                return;
            }
            if (input && !isKey(input.value)) {
                // Not a license key: nothing to send; the browser checks the consent box itself.
                event.preventDefault();
                input.focus();
                return;
            }
            window.setTimeout(function () {
                if (!event.defaultPrevented) {
                    form.setAttribute('data-g25-sent', '1');
                    // When the page stays (Esc, a network error), the form works again after a while.
                    window.setTimeout(function () { form.removeAttribute('data-g25-sent'); }, 15000);
                }
            }, 0);
        });
        update();

        return {form: form, input: input, box: box, update: update};
    }

    function confirmations(root) {
        Array.prototype.forEach.call(root.querySelectorAll('form[data-g25-confirm]'), function (form) {
            form.addEventListener('submit', function (event) {
                if (!window.confirm(form.getAttribute('data-g25-confirm'))) {
                    event.preventDefault();
                }
            });
        });
    }

    return function (config, root) {
        var forms = Array.prototype.map.call(root.querySelectorAll('form[data-g25-form]'), setup);
        var key = takeKeyFromAddress();
        var target = null;
        var status;
        var error;
        var i;

        confirmations(root);
        if (key === null) {
            return;
        }
        for (i = 0; i < forms.length; i++) {
            if (forms[i].input && forms[i].form.hasAttribute('data-g25-key-form')) {
                target = forms[i];
                break;
            }
        }
        if (!target) {
            return;
        }
        status = target.form.querySelector('[data-g25-status]');
        if (!isKey(key)) {
            if (status) {
                status.textContent = target.form.getAttribute('data-g25-invalid') || '';
            }
            target.input.focus();

            return;
        }
        error = target.form.querySelector('[data-g25-error]');
        if (error) {
            error.parentNode.removeChild(error);
        }
        target.input.removeAttribute('aria-invalid');
        target.input.removeAttribute('aria-describedby');
        target.input.value = key;
        target.update();
        if (status) {
            status.textContent = target.form.getAttribute('data-g25-filled') || '';
        }
        (target.box || target.input).focus();
    };
});

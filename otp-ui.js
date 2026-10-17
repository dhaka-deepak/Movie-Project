/*
 * otp-ui.js
 *
 * Look & feel only. Does NOT submit, validate, count down or call the
 * server - all of that stays in the existing /JS/otp.js.
 *
 * Load order in otp.jsp:  otp-ui.js  ->  otp.js   (both "defer").
 *
 * What it does
 *   1. Draws the six YONO-style OTP boxes from the value of the real
 *      <input id="otp" name="otp">. The real input is kept (invisible,
 *      stretched over the boxes), so typing, paste, SMS autofill,
 *      form submit and otp.js all keep working exactly as before.
 *   2. Makes the A- / A / A+ buttons in the top bar work.
 *   3. Shows a text logo if the yono logo image cannot be loaded.
 */
(function () {

    'use strict';

    function ready(fn) {

        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', fn);
        } else {
            fn();
        }
    }


    /* ---------------------------------------------------------
       1. OTP BOXES
       --------------------------------------------------------- */

    function initOtpBoxes() {

        var input = document.getElementById('otp');
        var container = document.getElementById('otpContainer');
        var boxesWrap = document.getElementById('otpBoxes');

        if (!input || !container || !boxesWrap) {
            return;
        }

        var boxes = boxesWrap.querySelectorAll('.otp-box');

        if (!boxes.length) {
            return;
        }

        var mask = container.getAttribute('data-mask') !== 'false';

        function render() {

            var value = input.value || '';

            var focused = document.activeElement === input;

            var activeIndex = Math.min(value.length, boxes.length - 1);

            for (var i = 0; i < boxes.length; i++) {

                var ch = value.charAt(i);

                boxes[i].textContent = ch ? (mask ? '\u2022' : ch) : '';

                boxes[i].classList.toggle('filled', ch !== '');

                boxes[i].classList.toggle('active',
                        focused && i === activeIndex);
            }
        }

        /* keep the caret at the end so the highlighted box is always
           the one that receives the next digit */
        function caretToEnd() {

            var end = (input.value || '').length;

            try {
                input.setSelectionRange(end, end);
            } catch (e) { /* some input types do not support it */ }
        }

        /* Re-render when otp.js (or anything else) sets input.value
           from script, e.g. clearing the field after a wrong OTP.   */
        var nativeValue =
                Object.getOwnPropertyDescriptor(
                        HTMLInputElement.prototype, 'value');

        if (nativeValue && nativeValue.configurable) {

            Object.defineProperty(input, 'value', {

                configurable: true,

                enumerable: nativeValue.enumerable,

                get: function () {
                    return nativeValue.get.call(this);
                },

                set: function (v) {
                    nativeValue.set.call(this, v);
                    render();
                }
            });
        }

        input.addEventListener('input', render);
        input.addEventListener('change', render);
        input.addEventListener('keyup', render);

        input.addEventListener('focus', function () {
            caretToEnd();
            render();
        });

        input.addEventListener('blur', render);

        input.addEventListener('click', caretToEnd);
        input.addEventListener('mouseup', caretToEnd);
        input.addEventListener('touchend', caretToEnd);

        /* ignore caret-moving keys: digits are always typed at the end */
        input.addEventListener('keydown', function (e) {

            if (e.key === 'ArrowLeft' || e.key === 'ArrowRight' ||
                e.key === 'Home' || e.key === 'End') {
                e.preventDefault();
                caretToEnd();
            }
        });

        if (input.form) {
            input.form.addEventListener('reset', function () {
                setTimeout(render, 0);
            });
        }

        /* back/forward cache restore */
        window.addEventListener('pageshow', render);

        /* switch from the plain input to the boxes */
        container.classList.add('otp-enhanced');

        render();
    }


    /* ---------------------------------------------------------
       2. A- / A / A+
       --------------------------------------------------------- */

    function initFontSize() {

        var buttons = document.querySelectorAll('[data-font]');

        if (!buttons.length) {
            return;
        }

        var DEFAULT_SIZE = 14;
        var MIN_SIZE = 12;
        var MAX_SIZE = 18;

        var size = DEFAULT_SIZE;

        function apply() {
            document.documentElement.style.fontSize = size + 'px';
        }

        for (var i = 0; i < buttons.length; i++) {

            buttons[i].addEventListener('click', function () {

                var action = this.getAttribute('data-font');

                if (action === 'up') {
                    size = Math.min(MAX_SIZE, size + 2);
                } else if (action === 'down') {
                    size = Math.max(MIN_SIZE, size - 2);
                } else {
                    size = DEFAULT_SIZE;
                }

                apply();
            });
        }
    }


    /* ---------------------------------------------------------
       3. LOGO FALLBACK
       --------------------------------------------------------- */

    function initLogoFallback() {

        var logo = document.getElementById('brandLogo');
        var fallback = document.getElementById('brandFallback');

        if (!logo || !fallback) {
            return;
        }

        function useFallback() {
            logo.hidden = true;
            fallback.hidden = false;
        }

        if (logo.complete && logo.naturalWidth === 0) {
            useFallback();
        } else {
            logo.addEventListener('error', useFallback);
        }
    }


    ready(function () {
        initOtpBoxes();
        initFontSize();
        initLogoFallback();
    });

})();

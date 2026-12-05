
/* =================================
   STEGOSECURE - JAVASCRIPT
================================= */

// Show selected file name in the browser
document.addEventListener("DOMContentLoaded", function () {

    const fileInputs = document.querySelectorAll(
        'input[type="file"]'
    );

    fileInputs.forEach(function (input) {

        input.addEventListener("change", function () {

            const file = this.files[0];

            if (file) {
                console.log("Selected file:", file.name);
            }

        });

    });

    // Confirm before logout
    const logoutLinks = document.querySelectorAll(
        'a[href*="logout"]'
    );

    logoutLinks.forEach(function (link) {

        link.addEventListener("click", function (event) {

            const confirmLogout = confirm(
                "Are you sure you want to logout?"
            );

            if (!confirmLogout) {
                event.preventDefault();
            }

        });

    });

    // Prevent accidental empty form submission
    const forms = document.querySelectorAll("form");

    forms.forEach(function (form) {

        form.addEventListener("submit", function (event) {

            const requiredInputs =
                form.querySelectorAll("[required]");

            for (const input of requiredInputs) {

                if (!input.value.trim()) {

                    event.preventDefault();

                    alert("Please fill all required fields.");

                    input.focus();

                    return;
                }
            }

        });

    });

});

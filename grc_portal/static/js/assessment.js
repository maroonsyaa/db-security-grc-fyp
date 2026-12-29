document.addEventListener("DOMContentLoaded", function () {

    const platform = document.getElementById("platform");
    const level = document.getElementById("level");
    const profileHint = document.getElementById("profile-hint");

    if (!platform || !level || !profileHint) {
        return;
    }

    const levelTwo = level.querySelector('option[value="2"]');

    function updateAssessmentProfile() {

        if (platform.value === "postgresql") {

            levelTwo.disabled = true;
            level.value = "1";

            profileHint.textContent =
                "PostgreSQL currently supports Level 1 only.";

        } else {

            levelTwo.disabled = false;

            profileHint.textContent =
                "MySQL supports Level 1 and Level 2.";

        }
    }

    platform.addEventListener(
        "change",
        updateAssessmentProfile
    );

    updateAssessmentProfile();

});
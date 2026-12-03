(function () {
  try {
    var allowed = {
      "skopra-dark": true,
      "skopra-light": true,
      blue: true,
      orange: true,
      matrix: true,
      "midnight-oled": true,
      daylight: true,
      "high-contrast": true,
    };
    var saved = localStorage.getItem("skopra:theme");
    var theme = saved && allowed[saved] ? saved : "skopra-dark";
    document.documentElement.setAttribute("data-theme", theme);
  } catch (e) {
    document.documentElement.setAttribute("data-theme", "skopra-dark");
  }
})();

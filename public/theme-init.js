(function () {
  try {
    var allowed = {
      blue: true,
      orange: true,
      matrix: true,
      "midnight-oled": true,
      daylight: true,
      "high-contrast": true,
    };
    var saved = localStorage.getItem("ubuntu-sentinel:theme");
    var theme = saved && allowed[saved] ? saved : "blue";
    document.documentElement.setAttribute("data-theme", theme);
  } catch (e) {
    document.documentElement.setAttribute("data-theme", "blue");
  }
})();

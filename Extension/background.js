// Al pulsar el icono de la extensión se abre la página con la zona de arrastrar y soltar.
chrome.action.onClicked.addListener(() => {
  chrome.tabs.create({ url: chrome.runtime.getURL("app.html") });
});

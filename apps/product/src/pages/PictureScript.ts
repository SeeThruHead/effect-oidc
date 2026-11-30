export const PATH = "/assets/picture.js"

export const script = `(() => {
  const SIDE = 256;
  const shrink = async (file) => {
    const image = await createImageBitmap(file);
    const side = Math.min(image.width, image.height);
    const canvas = Object.assign(document.createElement("canvas"), { width: SIDE, height: SIDE });
    const left = (image.width - side) / 2;
    const top = (image.height - side) / 2;
    canvas.getContext("2d").drawImage(image, left, top, side, side, 0, 0, SIDE, SIDE);
    return canvas.toDataURL("image/webp", 0.85).split(",")[1];
  };
  document.querySelectorAll("form[data-picture]").forEach((form) => {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const problem = form.querySelector("[role=alert]");
      problem.textContent = "";
      try {
        form.elements.picture.value = await shrink(form.querySelector("input[type=file]").files[0]);
        form.submit();
      } catch {
        problem.textContent = "That picture could not be read. Try another one.";
      }
    });
  });
})();
`

export const PATH = "/assets/passkey.js"

export const script = `(() => {
  const post = async (url) => {
    const reply = await fetch(url, { method: "POST" });
    if (!reply.ok) throw new Error("The server could not start this.");
    return reply.json();
  };
  const signIn = async (form) => {
    const options = await post(form.dataset.options);
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options);
    const { id, response } = (await navigator.credentials.get({ publicKey })).toJSON();
    const { authenticatorData, clientDataJSON, signature } = response;
    return { challenge: options.challenge, id, authenticatorData, clientDataJSON, signature };
  };
  const register = async (form) => {
    const options = await post(form.dataset.options);
    const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
    const { response } = (await navigator.credentials.create({ publicKey })).toJSON();
    const { attestationObject, clientDataJSON } = response;
    return { challenge: options.challenge, attestationObject, clientDataJSON, name: form.elements.name.value };
  };
  const ceremonies = { "sign-in": signIn, register };
  document.querySelectorAll("form[data-passkey]").forEach((form) => {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const problem = form.querySelector("[role=alert]");
      problem.textContent = "";
      try {
        form.elements.answer.value = JSON.stringify(await ceremonies[form.dataset.passkey](form));
        form.submit();
      } catch (error) {
        problem.textContent = error.name === "NotAllowedError" ? "That was cancelled. Try again." : error.message;
      }
    });
  });
})();
`

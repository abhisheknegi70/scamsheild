"""ScamShield AI: Streamlit front end (milestone 3.3).

Run (API in another terminal first):
    uv run uvicorn scamshield.api.main:app
    uv run streamlit run ui/app.py

Rendering rule: anything that came from the user or the API is shown with
st.text / st.code (no Markdown, no HTML). Only fixed strings written in this file
or in scamshield.ui.presenter go through Markdown.
"""

from __future__ import annotations

import streamlit as st

from scamshield.actions import reporting_channels
from scamshield.ocr import load_ocr_config
from scamshield.schemas import MAX_TEXT_CHARS, MAX_URL_CHARS, SCHEMA_VERSION
from scamshield.ui import client
from scamshield.ui.presenter import (
    LINK_NOTICE,
    QR_FAILED,
    QR_UNREADABLE,
    ResultView,
    build_view,
    defang,
    qr_cards,
    qr_has_defanged_text,
    qr_not_checked_message,
    service_is_older,
)

LOW_CONFIDENCE = load_ocr_config().low_confidence_warning

st.set_page_config(page_title="ScamShield AI", page_icon="🛡️", layout="centered")

st.title("🛡️ ScamShield AI")
st.markdown("**Think before you click. Verify before you trust.**")
st.caption(
    "Student research prototype. It can be wrong in both directions. It does not replace "
    "your bank, the police or official advisories."
)

with st.expander("Before you paste: privacy", expanded=False):
    st.markdown(
        "- Remove your own OTPs, passwords, card or account numbers and Aadhaar details first.\n"
        "- Your text and screenshots are checked on this computer and never saved to a "
        "file by ScamShield. The page keeps your upload in memory until you close or reload "
        "it, and uploads over 1 MB pass briefly through a temporary file that is deleted "
        "automatically.\n"
        "- Crop screenshots to the suspicious message; hide your own name and number if you can.\n"
        "- Links are **not opened**. We only read the address as text."
    )

with st.form("analyze_form", clear_on_submit=False):
    text = st.text_area(
        "Paste the suspicious message",
        max_chars=MAX_TEXT_CHARS,
        height=160,
        placeholder="e.g. Dear customer, your KYC has expired. Update now at ...",
        key="message_text",
    )
    url = st.text_input(
        "Or paste just a link (optional)",
        max_chars=MAX_URL_CHARS,
        placeholder="e.g. bit.ly/abc123",
        key="message_url",
    )
    screenshot = st.file_uploader(
        "Or upload a screenshot of the message or of a QR code (English or Hinglish text; "
        "PNG, JPEG or WebP, up to 5 MB)",
        type=["png", "jpg", "jpeg", "webp"], max_upload_size=5,
        # A new key after each check clears the old screenshot, so it is never silently
        # merged into the next check (review finding).
        key=f"screenshot_{st.session_state.get('upload_round', 0)}",
    )
    st.caption("QR codes in a screenshot are read too. Links and payment codes are read as "
               "text and never opened.")
    submitted = st.form_submit_button("Check this message", type="primary", key="submit")


def render(view: ResultView) -> None:
    lvl = view.level
    getattr(st, lvl.kind)(f"{lvl.icon} **{lvl.title}**\n\n{lvl.message}")
    if view.has_defanged_text:  # explain [.], [:] and hxxp wherever they appear below
        st.caption(LINK_NOTICE)

    if view.show_limitations_up_front:
        st.subheader("Why we could not decide")
        st.text(view.limitations)

    if view.scam_types:
        st.subheader("Looks most like")
        for label in view.scam_types:
            st.text(f"- {label}")

    if view.scam_evidence:
        st.subheader(view.evidence_heading)
        for ev in view.scam_evidence:
            with st.container(border=True):
                st.text(ev.signal)
                st.code(ev.excerpt, language=None, wrap_lines=True)

    if view.legit_evidence:
        st.subheader("Signs that it may be genuine")
        for ev in view.legit_evidence:
            with st.container(border=True):
                st.text(ev.signal)
                st.code(ev.excerpt, language=None, wrap_lines=True)

    st.subheader("What you should do next")
    for i, action in enumerate(view.actions, start=1):
        st.text(f"{i}. {action}")

    if not view.show_limitations_up_front:
        with st.expander("What this check could not do"):
            st.text(view.limitations)
    with st.expander("Details for analysts"):
        st.json(view.details, expanded=True)


def render_ocr(ocr) -> None:
    """Show what was read, so the user can spot misreadings (plain text, links defanged)."""
    with st.expander("Text we read from your screenshot", expanded=True):
        if ocr.text.strip():
            shown = defang(ocr.text)
            if shown != ocr.text:
                st.caption(LINK_NOTICE)
            st.code(shown, language=None, wrap_lines=True)
        else:
            st.text("No readable text was found in the screenshot.")
        problems = []
        if ocr.mean_confidence is not None and ocr.mean_confidence < LOW_CONFIDENCE:
            problems.append("parts of it were hard to read")
        if ocr.dropped_lines:
            problems.append(f"{ocr.dropped_lines} line(s) could not be read")
        if ocr.run_together:
            problems.append("some words ran together")
        if ocr.partial:
            problems.append("only the top part of this very long screenshot was read")
        if problems:
            st.warning("Check the text above: " + "; ".join(problems) + ". If it looks wrong, "
                       "paste the message text instead.")


def render_qr(qr) -> None:
    """Show each decoded QR code (plain text, defanged) so the user sees what it really does."""
    cards = qr_cards(qr)
    if not (cards or qr.unreadable or qr.failed or qr.not_checked):
        return
    with st.expander("QR codes in your screenshot", expanded=True):
        if qr_has_defanged_text(cards):
            st.caption(LINK_NOTICE)
        for card in cards:
            with st.container(border=True):
                st.text(card.title)
                st.code(card.content, language=None, wrap_lines=True)
                for line in card.details:
                    st.text(line)
                st.caption(card.explain)  # fixed text from the presenter
        # Fixed text only (the count is an integer from our own service).
        if qr.not_checked:
            st.warning(qr_not_checked_message(int(qr.not_checked)))
        if qr.unreadable:
            st.warning(QR_UNREADABLE)
        if qr.failed:
            st.warning(QR_FAILED)


def checked_inputs(text: str, url: str, screenshot) -> str:
    parts = (["your pasted text"] if text.strip() else []) + (["your link"] if url.strip() else [])
    if screenshot is not None:
        parts.append("your screenshot")
    return "Checked: " + " + ".join(parts) + "."


shown_actions: list[str] = []
if submitted:
    payload: dict = {}
    if text.strip():
        payload["text"] = text
    if url.strip():
        payload["url"] = url.strip()
    max_bytes = load_ocr_config().max_bytes
    if screenshot is None and not payload:
        st.warning("Please paste a message or a link, or upload a screenshot, first.")
    elif screenshot is not None and screenshot.size > max_bytes:
        st.error("The screenshot is too large (limit 5 MB). Please crop it or use a smaller image.")
    else:
        try:
            if screenshot is not None:
                with st.spinner("Reading the screenshot... (the first one can take a few seconds)"):
                    result = client.analyze_image(screenshot.getvalue(), text or None,
                                                  url.strip() or None)
            else:
                with st.spinner("Checking..."):
                    result = client.analyze(payload)
        except client.BackendError as exc:
            st.error(str(exc))
        else:
            st.caption(checked_inputs(text, url, screenshot))
            view = build_view(result)
            render(view)
            if getattr(result, "ocr", None) is not None:
                render_ocr(result.ocr)
            if getattr(result, "qr", None) is not None:
                render_qr(result.qr)
            if screenshot is not None and service_is_older(result.meta.schema_version,
                                                           SCHEMA_VERSION):
                st.info("QR codes were not checked: the ScamShield service is an older "
                        "version. Restart it to use QR checks.")
            shown_actions = view.actions
        finally:
            # Clear the screenshot after ANY check, even a failed one, so following the
            # advice "paste the text instead" really checks the pasted text (verification).
            if screenshot is not None:
                st.session_state["upload_round"] = st.session_state.get("upload_round", 0) + 1

st.divider()
money_lost = reporting_channels()["channels"]["money_lost"]["en"]
if money_lost not in shown_actions:  # avoid repeating the same advice twice on one page
    st.caption("Lost money or shared bank details?")
    st.text(money_lost)

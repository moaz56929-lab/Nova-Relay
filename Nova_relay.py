# ============================================================
# NOVA RELAY
# Central Message Relay for Nova Servers
# ============================================================

import os
import secrets
import requests
import streamlit as st


# ============================================================
# PAGE
# ============================================================

st.set_page_config(
    page_title="Nova Relay",
    page_icon="📡",
    layout="centered",
)


# ============================================================
# CONFIGURATION
# ============================================================

# المفتاح السري يتم وضعه في Streamlit Secrets
RELAY_SECRET = st.secrets.get("RELAY_SECRET", "")

if not RELAY_SECRET:
    st.error("❌ RELAY_SECRET غير موجود في Streamlit Secrets.")
    st.stop()


# ============================================================
# SECURITY
# ============================================================

def verify_secret(received_secret):
    if not received_secret:
        return False

    return secrets.compare_digest(
        str(received_secret),
        str(RELAY_SECRET)
    )


# ============================================================
# RELAY FUNCTION
# ============================================================

def relay_message(target_url, payload, received_secret):

    # التحقق من المفتاح
    if not verify_secret(received_secret):

        return {
            "status": "ERROR",
            "code": 401,
            "message": "Unauthorized"
        }

    # التحقق من الوجهة
    if not target_url:

        return {
            "status": "ERROR",
            "code": 400,
            "message": "Target URL is required"
        }

    try:

        response = requests.post(
            target_url,
            json=payload,
            headers={
                "Authorization": f"Bearer {RELAY_SECRET}"
            },
            timeout=60
        )

        return {
            "status": "SUCCESS",
            "target_status": response.status_code,
            "response": response.text[:5000]
        }

    except requests.RequestException as error:

        return {
            "status": "ERROR",
            "code": 502,
            "message": "Target server unreachable",
            "details": str(error)
        }


# ============================================================
# INTERFACE
# ============================================================

st.title("📡 Nova Relay")

st.caption(
    "Central message relay between Nova servers."
)

st.success("🟢 Relay Online")


# ============================================================
# SYSTEM INFORMATION
# ============================================================

st.divider()

st.subheader("📊 Relay Status")

st.json({
    "service": "Nova Relay",
    "status": "ONLINE",
    "role": "MESSAGE_RELAY",
    "storage": False,
    "database": False,
    "queue": False,
    "ai_processing": False,
})


# ============================================================
# INTERNAL TEST
# ============================================================

st.divider()

st.subheader("🔐 Relay Test")

secret_input = st.text_input(
    "Relay Secret",
    type="password"
)

target_url = st.text_input(
    "Target Server URL",
    placeholder="https://example-server.com/receive"
)

message = st.text_area(
    "Message",
    placeholder='{"type": "TEST", "message": "Hello Nova"}'
)


# ============================================================
# SEND
# ============================================================

if st.button("📡 Send Message"):

    if not verify_secret(secret_input):

        st.error("❌ Unauthorized")

    elif not target_url:

        st.error("❌ اكتب Target URL")

    elif not message:

        st.error("❌ اكتب الرسالة")

    else:

        try:

            import json

            payload = json.loads(message)

        except json.JSONDecodeError:

            st.error(
                "❌ الرسالة لازم تكون JSON صحيحة."
            )

            st.stop()

        result = relay_message(
            target_url,
            payload,
            secret_input
        )

        st.json(result)


# ============================================================
# SECURITY NOTICE
# ============================================================

st.divider()

st.caption(
    "Nova Relay لا يخزن الرسائل أو الملفات أو النتائج. "
    "وظيفته تمرير الرسائل فقط."
)


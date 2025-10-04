package com.example.passkeydemo

import android.app.Activity
import android.os.Bundle
import android.util.Log
import android.widget.Button
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.credentials.*
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.*
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject

class PasskeyDemoActivity : ComponentActivity() {
    private val baseUrl =
        "https://palaeoentomologic-simone-hyperlipaemic.ngrok-free.dev" // <-- set your FastAPI host
    private val rpId =
        "palaeoentomologic-simone-hyperlipaemic.ngrok-free.dev"              // <-- must match your domain + DAL
    private lateinit var status: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        status = TextView(this).apply { text = "Ready"; textSize = 16f; setPadding(40, 60, 40, 40) }
        val btnReg = Button(this).apply { text = "Register Passkey" }
        val btnSign = Button(this).apply { text = "Sign in with Passkey" }
        val root = android.widget.LinearLayout(this).apply {
            orientation =
                android.widget.LinearLayout.VERTICAL; addView(status); addView(btnReg); addView(
            btnSign
        )
        }
        setContentView(root)

        btnReg.setOnClickListener { lifecycleScope.launch { register(this@PasskeyDemoActivity) } }
        btnSign.setOnClickListener { lifecycleScope.launch { signIn(this@PasskeyDemoActivity) } }
    }

    // --- Register (create) a passkey ---
    private suspend fun register(activity: Activity) {
        val credMan = CredentialManager.create(activity)
        try {
            // 1) Ask server for PublicKeyCredentialCreationOptions (JSON form)
            val wrapped = post(
                "$baseUrl/webauthn/registration/options",
                JSONObject(
                    mapOf(
                        "username" to "jarkko@example.com",
                        "displayName" to "Jarkko",
                        "rpId" to rpId
                    )
                ).toString()
            )

            // wrapped: the raw response body from the server (String)
            val outer = JSONObject(wrapped)

            // publicKey is a STRING that already contains the inner JSON
            val publicKeyJsonString = outer.getString("publicKey")

            // 2) Invoke Credential Manager to create passkey
            val req = CreatePublicKeyCredentialRequest(requestJson = publicKeyJsonString)
            val res = credMan.createCredential(activity, req) as CreatePublicKeyCredentialResponse

            // res is CreatePublicKeyCredentialResponse
            val attestationJson = res.registrationResponseJson  // a JSON string

            // Wrap it under "credential"
            val payload = JSONObject().put("credential", JSONObject(attestationJson)).toString()

            val ok = post("$baseUrl/webauthn/registration/verify", payload)  // Content-Type: application/json

            Log.d("verify", ok)
            status.text =
                if (JSONObject(ok).optBoolean("verified")) "✅ Registered"
                    else
                        "❌ Verify failed"
        } catch (e: Exception) {
            Log.d("register", e.message!!)
            status.text = "❌ Registration error: ${e.message}"
        }
    }

    // --- Sign in (get) with passkey ---
    private suspend fun signIn(activity: Activity) {
        val credMan = CredentialManager.create(activity)
        try {
            // 1) Ask server for PublicKeyCredentialRequestOptions (JSON form)
            val optionsWrapped = post(
                "$baseUrl/webauthn/authentication/options",
                JSONObject(mapOf("rpId" to rpId, "username" to JSONObject.NULL)).toString()
            )


            // 2) UNWRAP: server returned {"publicKey":"<stringified inner JSON>"}
            val requestJson = JSONObject(optionsWrapped).getString("publicKey")


            // 2) Ask provider for an assertion (passkey or password fallback)
            val getReq = GetCredentialRequest(
                listOf(
                    GetPublicKeyCredentialOption(requestJson)
                )
            )
            val resp = credMan.getCredential(activity, getReq)

            when (val c = resp.credential) {
                is PublicKeyCredential -> {
                    val assertionJson = c.authenticationResponseJson
                    // 4) WRAP for server: {"credential": { ... }}
                    val payload = JSONObject()
                        .put("credential", JSONObject(assertionJson))
                        .toString()
                    val ok = post(
                        "$baseUrl/webauthn/authentication/verify",
                        payload
                    )
                    Log.d("signIn", ok)
                    status.text =
                        if (JSONObject(ok).optBoolean("verified"))
                            "✅ Signed in"
                        else
                            "❌ Verify failed" +ok
                }

                else -> status.text = "❌ Unexpected credential type"
            }
        } catch (e: Exception) {
            status.text = "❌ Sign-in error: ${e.message}"
        }
    }

    // --- tiny OkHttp helper ---
    private val client = OkHttpClient()
    private suspend fun post(url: String, body: String): String = withContext(Dispatchers.IO) {
        val req = Request.Builder()
            .url(url)
            .post(body.toRequestBody("application/json".toMediaType()))
            .build()
        client.newCall(req).execute()
            .use { it.body?.string() ?: throw IllegalStateException("Empty body") }
    }
}

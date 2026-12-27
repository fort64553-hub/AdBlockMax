package com.example.adblockmax

import android.app.Activity
import android.net.VpnService
import android.content.Intent
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    private lateinit var status: TextView
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(36, 64, 36, 36)
        }
        val title = TextView(this).apply { text = "AdBlock Max"; textSize = 30f }
        status = TextView(this).apply { text = "Защита выключена"; textSize = 18f; setPadding(0, 28, 0, 28) }
        val start = Button(this).apply {
            text = "Включить защиту"
            setOnClickListener {
                val intent = VpnService.prepare(this@MainActivity)
                if (intent != null) startActivityForResult(intent, 100)
                else onActivityResult(100, RESULT_OK, null)
            }
        }
        val stop = Button(this).apply {
            text = "Выключить защиту"
            setOnClickListener {
                stopService(Intent(this@MainActivity, DnsBlockVpnService::class.java))
                status.text = "Защита выключена"
            }
        }
        val note = TextView(this).apply {
            text = "Фильтрация DNS-запросов через локальный VPN. Некоторые приложения используют собственный DNS/DoH и могут обходить фильтр."
            textSize = 14f
            setPadding(0, 28, 0, 0)
        }
        layout.addView(title); layout.addView(status); layout.addView(start); layout.addView(stop); layout.addView(note)
        setContentView(layout)
    }
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 100 && resultCode == RESULT_OK) {
            startService(Intent(this, DnsBlockVpnService::class.java))
            status.text = "Защита включена"
        }
    }
}

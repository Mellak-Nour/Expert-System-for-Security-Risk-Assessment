import flet as ft
import pandas as pd
from cyber_expert_system import forward_chaining

rules_df = pd.read_csv("rules.csv")

# Fields that must be numeric
NUMERIC_FIELDS = [
    "Password_Length",
    "Login_Attempts",
    "Open_Ports"
]

def main(page: ft.Page):
    page.title = "CYBERGUARD - Security Analysis System"
    page.theme_mode = ft.ThemeMode.DARK
    page.bgcolor = "#0a0f1e"
    page.window_width = 1200
    page.window_height = 900
    page.scroll = ft.ScrollMode.AUTO
    page.padding = 0

    inputs = {}

    def add_input(label, key, icon=None):
        field = ft.TextField(
            label=label,
            width=380,
            border_color="#5aa3ff",
            focused_border_color="#00d9ff",
            label_style=ft.TextStyle(color="#7eb3ff"),
            text_style=ft.TextStyle(color="#e1e8f0"),
            cursor_color="#00d9ff",
            bgcolor="#151b2e",
            border_radius=8,
        )
        inputs[key] = field
        return field

    # Organize inputs into categories
    auth_section = ft.Container(
        content=ft.Column([
            ft.Text("🔐 AUTHENTICATION", size=18, weight=ft.FontWeight.BOLD, color="#00d9ff"),
            add_input("Password Length", "Password_Length"),
            add_input("Password Reuse (Yes/No)", "Password_Reuse"),
            add_input("Two Factor Authentication (Yes/No)", "Two_Factor_Authentication"),
            add_input("Login Attempts", "Login_Attempts"),
            add_input("Shared Accounts (Yes/No)", "Shared_Accounts"),
        ], spacing=12),
        bgcolor="#151b2e",
        border=ft.border.all(2, "#5aa3ff"),
        border_radius=12,
        padding=20,
    )

    system_section = ft.Container(
        content=ft.Column([
            ft.Text("💻 SYSTEM SECURITY", size=18, weight=ft.FontWeight.BOLD, color="#00d9ff"),
            add_input("OS Updates (Yes/No)", "OS_Updates"),
            add_input("Antivirus (Yes/No)", "Antivirus"),
            add_input("Firewall (Yes/No)", "Firewall"),
        ], spacing=12),
        bgcolor="#151b2e",
        border=ft.border.all(2, "#5aa3ff"),
        border_radius=12,
        padding=20,
    )

    network_section = ft.Container(
        content=ft.Column([
            ft.Text("🌐 NETWORK SECURITY", size=18, weight=ft.FontWeight.BOLD, color="#00d9ff"),
            add_input("Public WiFi (Yes/No)", "Public_WiFi"),
            add_input("VPN (Yes/No)", "VPN"),
            add_input("Open Ports", "Open_Ports"),
            add_input("Router Password Default (Yes/No)", "Router_Password_Default"),
        ], spacing=12),
        bgcolor="#151b2e",
        border=ft.border.all(2, "#5aa3ff"),
        border_radius=12,
        padding=20,
    )

    behavior_section = ft.Container(
        content=ft.Column([
            ft.Text("👤 USER BEHAVIOR", size=18, weight=ft.FontWeight.BOLD, color="#00d9ff"),
            add_input("Email Attachments Unknown (Yes/No)", "Email_Attachments_Unknown"),
            add_input("Security Training (Yes/No)", "Security_Training"),
            add_input("Clicking Suspicious Links (Yes/No)", "Clicking_Suspicious_Links"),
        ], spacing=12),
        bgcolor="#151b2e",
        border=ft.border.all(2, "#5aa3ff"),
        border_radius=12,
        padding=20,
    )

    data_section = ft.Container(
        content=ft.Column([
            ft.Text("💾 DATA PROTECTION", size=18, weight=ft.FontWeight.BOLD, color="#00d9ff"),
            add_input("Backups (None/Local/Cloud)", "Backups"),
            add_input("Encryption (Yes/No)", "Encryption"),
            add_input("USB Usage Unknown (Yes/No)", "USB_Usage_Unknown"),
        ], spacing=12),
        bgcolor="#151b2e",
        border=ft.border.all(2, "#5aa3ff"),
        border_radius=12,
        padding=20,
    )

    output_box = ft.Column(spacing=12)

    def analyze(e):
        facts = {}

        for key, field in inputs.items():
            value = field.value
            
            # Skip None or empty fields
            if value is None or not value.strip():
                continue

            value = value.strip()

            if key in NUMERIC_FIELDS:
                try:
                    facts[key] = int(value)
                except:
                    continue  # Skip invalid numeric values
            else:
                facts[key] = value.capitalize()

        # Debug: Print what facts were collected
        print("Facts collected:", facts)
        
        final_facts, reasoning = forward_chaining(rules_df, facts)

        output_box.controls.clear()
        
        # Header
        output_box.controls.append(
            ft.Container(
                content=ft.Text(
                    "⚡ THREAT ANALYSIS REPORT",
                    size=24,
                    weight=ft.FontWeight.BOLD,
                    color="#00d9ff"
                ),
                bgcolor="#151b2e",
                padding=15,
                border_radius=10,
                border=ft.border.all(2, "#00d9ff"),
            )
        )

        # Reasoning results
        for r in reasoning:
            output_box.controls.append(
                ft.Container(
                    content=ft.Column([
                        ft.Text(
                            f"[{r['Rule']}] {r['Inference']}", 
                            color="#ff6bb5",
                            weight=ft.FontWeight.BOLD,
                            size=14
                        ),
                        ft.Text(
                            f"➜ {r['Recommendation']}", 
                            color="#5fdc8f",
                            italic=True,
                            size=13
                        )
                    ], spacing=5),
                    bgcolor="#1a2332",
                    padding=12,
                    border_radius=8,
                    border=ft.border.all(1, "#5aa3ff"),
                )
            )

        # Global Risk
        risk_level = final_facts.get('Global_Cyber_Risk', 'Low')
        risk_colors = {
            'Low': '#5fdc8f',
            'Medium': '#ffb74d',
            'High': '#ff6bb5',
            'Critical': '#ff5252'
        }
        risk_color = risk_colors.get(risk_level, '#ffb74d')

        output_box.controls.append(
            ft.Container(
                content=ft.Column([
                    ft.Text(
                        "GLOBAL THREAT LEVEL",
                        size=16,
                        color="#00d9ff",
                        weight=ft.FontWeight.BOLD
                    ),
                    ft.Text(
                        risk_level.upper(),
                        size=32,
                        color=risk_color,
                        weight=ft.FontWeight.BOLD
                    )
                ], horizontal_alignment=ft.CrossAxisAlignment.CENTER, spacing=5),
                bgcolor="#151b2e",
                padding=20,
                border_radius=12,
                border=ft.border.all(3, risk_color),
                margin=ft.margin.only(top=20)
            )
        )

        # Final Recommendation
        recommendation = final_facts.get('Final_Recommendation', 'Safe')
        output_box.controls.append(
            ft.Container(
                content=ft.Column([
                    ft.Text(
                        "SYSTEM RECOMMENDATION",
                        size=16,
                        color="#00d9ff",
                        weight=ft.FontWeight.BOLD
                    ),
                    ft.Text(
                        recommendation.upper(),
                        size=28,
                        color="#ff6bb5",
                        weight=ft.FontWeight.BOLD
                    )
                ], horizontal_alignment=ft.CrossAxisAlignment.CENTER, spacing=5),
                bgcolor="#151b2e",
                padding=20,
                border_radius=12,
                border=ft.border.all(3, "#ff6bb5"),
            )
        )

        page.update()

    btn = ft.Container(
        content=ft.ElevatedButton(
            "🔍 INITIATE SECURITY SCAN",
            on_click=analyze,
            bgcolor="#00d9ff",
            color="#0a0f1e",
            width=350,
            height=50,
            style=ft.ButtonStyle(
                shape=ft.RoundedRectangleBorder(radius=10),
                text_style=ft.TextStyle(size=16, weight=ft.FontWeight.BOLD),
            )
        ),
        margin=ft.margin.only(top=20, bottom=20)
    )

    # Header banner
    header = ft.Container(
        content=ft.Column([
            ft.Text(
                "⚡ CYBERGUARD ⚡",
                size=42,
                weight=ft.FontWeight.BOLD,
                color="#00d9ff",
                text_align=ft.TextAlign.CENTER
            ),
            ft.Text(
                "ADVANCED THREAT DETECTION & SECURITY ANALYSIS SYSTEM",
                size=14,
                color="#5fdc8f",
                text_align=ft.TextAlign.CENTER,
                italic=True
            ),
        ], horizontal_alignment=ft.CrossAxisAlignment.CENTER, spacing=5),
        bgcolor="#151b2e",
        padding=25,
        border=ft.border.only(bottom=ft.BorderSide(3, "#00d9ff")),
        margin=ft.margin.only(bottom=30)
    )

    # Form sections in grid layout - reorganized layout
    form_grid = ft.Column([
        ft.Row([data_section, system_section, behavior_section], alignment=ft.MainAxisAlignment.CENTER, spacing=20),
        ft.Row([auth_section, network_section], alignment=ft.MainAxisAlignment.CENTER, spacing=20),
    ], spacing=20)

    # Results section
    results_container = ft.Container(
        content=output_box,
        bgcolor="#0a0f1e",
        padding=20,
        border_radius=12,
        border=ft.border.all(2, "#00d9ff"),
        margin=ft.margin.only(top=20)
    )

    # Main layout
    page.add(
        ft.Column(
            [
                header,
                form_grid,
                btn,
                results_container
            ],
            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            spacing=0,
            scroll=ft.ScrollMode.AUTO
        )
    )

ft.app(target=main)
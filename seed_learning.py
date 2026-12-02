"""
Xeltis Learning Platform — Seed Script
International Alert: Conflict Sensitivity in Extractive Industries

Creates all learning tables and seeds the full International Alert curriculum.
Safe to run multiple times (uses ON CONFLICT DO NOTHING).

Usage:
    cd /Users/sapiensndatabaye/Projects/WEB/Nova7_Mining
    python seed_learning.py
"""

import os, json, logging
from supabase import create_client
from dotenv import load_dotenv

load_dotenv()
logging.basicConfig(level=logging.INFO, format='%(asctime)s  %(message)s')
log = logging.getLogger("seed_learning")

SUPABASE_URL = os.getenv('SUPABASE_URL', 'https://weabfpujnqiefcoypybf.supabase.co')
SERVICE_KEY  = os.getenv('SUPABASE_SERVICE_ROLE_KEY')

def get_client():
    return create_client(SUPABASE_URL, SERVICE_KEY)

# ── Seed Data ─────────────────────────────────────────────────────────────────

PATH = {
    "title":       "Conflict Sensitivity in Extractive Industries",
    "description": (
        "A comprehensive training programme developed by International Alert to equip mining "
        "professionals, investors, and industry stakeholders with the analytical tools and practical "
        "frameworks needed to operate responsibly in fragile and conflict-affected states. Drawing on "
        "over 25 years of field experience across the DRC, Sierra Leone, Guinea, and Myanmar, this "
        "programme covers conflict analysis, natural resource governance, community engagement, FPIC, "
        "and conflict-sensitive operations — all grounded in the specific realities of mineral "
        "extraction in sub-Saharan Africa."
    ),
    "provider":    "International Alert",
    "level":       "Intermediate",
    "color":       "#0EA5E9",
    "icon":        "🌍",
    "published":   True,
}

COURSES = [
    {
        "title":       "Foundations of Conflict Sensitivity",
        "description": "Understand what conflict sensitivity means, where it comes from, and why it is non-negotiable for responsible mining operations in fragile states.",
        "level":       "Beginner",
        "color":       "#0EA5E9",
        "icon":        "🧭",
        "sort_order":  1,
        "lessons": [
            {
                "title":      "What is Conflict Sensitivity?",
                "duration":   "5 min",
                "sort_order": 1,
                "content": """Conflict sensitivity is the capacity of an organization to: understand the context in which it operates; understand the interaction between its interventions and that context; and act upon this understanding in order to avoid negative impacts and maximise positive impacts on conflict. This three-part definition — developed by International Alert and published in its Resource Pack for Conflict-Sensitive Approaches to Development, Humanitarian Assistance and Peace-building — has become the global standard for how corporations, NGOs, and governments think about their role in conflict-affected environments.

The concept emerged from painful lessons learned in the 1990s. When international organizations providing humanitarian assistance in Somalia, Rwanda, and the former Yugoslavia examined their own impact, they discovered that food aid, cash transfers, and infrastructure projects were sometimes being diverted to armed groups, deepening divisions between communities, or creating economic incentives for conflict to continue. Mary B. Anderson's 1999 book Do No Harm: How Aid Can Support Peace — Or War documented these unintended effects systematically and called on development practitioners to consider conflict dynamics as a fundamental part of program design.

For mining companies and other extractive industry actors, the implications are especially significant. The extractive sector is transformative by nature: a new mine reshapes the physical landscape, alters livelihoods across a wide radius, generates royalties and tax revenues that government actors will compete to control, attracts tens of thousands of migrant workers who alter local demographics, creates demands on water sources that existing communities depend on, and produces environmental changes whose effects can persist for generations. Each of these changes lands in a social and political environment that already has its own fault lines, power dynamics, and tensions. Conflict sensitivity asks: how will our presence and activities interact with those pre-existing dynamics — and what can we do differently to reduce harm and contribute to peace?

Applying conflict sensitivity does not mean avoiding difficult contexts. International Alert's experience across 25 conflict-affected countries shows that the question is never "should we operate here?" but "how can we operate responsibly here?" A mining project that applies genuine conflict sensitivity can become an anchor for local economic development, contribute to tax revenues that fund public services, provide formal employment that reduces vulnerability to recruitment by armed groups, and demonstrate that responsible governance of natural resources is achievable.""",
            },
            {
                "title":      "The Do No Harm Framework",
                "duration":   "6 min",
                "sort_order": 2,
                "content": """The Do No Harm (DNH) framework, developed by Mary B. Anderson at the Collaborative for Development Action and elaborated through the Local Capacities for Peace project, provides the analytical foundation for conflict-sensitive practice. The framework is built on two core observations: first, that any intervention in a conflict-affected context will have effects on that conflict; and second, that people living in conflict-affected areas possess existing capacities for peace alongside the dividers and tensions that drive conflict.

The framework asks practitioners to systematically map two categories: Dividers and Tensions — the factors that separate people and cause conflict — and Local Capacities for Peace (LCPs) — the existing resources, relationships, values, and institutions that can support peace and reduce violence. For a mining company entering a new operating area, Dividers and Tensions might include: competition between ethnic groups over access to mining license areas, historical grievances over land expropriation, unequal distribution of employment between migrant workers and local communities, state security forces with documented human rights abuses, or revenue disputes between national and provincial governments. Local Capacities for Peace might include: traditional authority structures with cross-community legitimacy, intermarriage patterns between communities, shared religious observances, cooperative farming institutions, or previous successful dispute resolution processes.

The Do No Harm framework then asks: how do our proposed activities interact with these dividers and capacities? A mining company that recruits workers exclusively through government intermediaries may inadvertently reinforce patronage networks that are themselves a source of conflict. A company that establishes a community development fund distributed through traditional chiefs may strengthen local governance legitimacy. A company that locates its water extraction intake upstream of a community's drinking water source is interacting with a potential divider in a negative way. The same company could locate its intake downstream instead — a simple operational change with significant conflict implications.

What makes Do No Harm powerful for the extractive industry is that it does not demand perfection or require companies to solve deep political problems beyond their control. It asks instead for systematic awareness: know the context, trace the connections between your operations and the conflict dynamics in that context, and make deliberate choices to avoid feeding the negative dynamics while reinforcing the positive ones. International Alert has applied this framework in mining contexts across the DRC, Sierra Leone, Guinea, and Myanmar, finding that even small operational adjustments — in recruitment, procurement, security protocols, and community investment — can produce meaningful reductions in conflict risk.""",
            },
            {
                "title":      "Conflict Sensitivity in the DRC Context",
                "duration":   "6 min",
                "sort_order": 3,
                "content": """The Democratic Republic of Congo presents one of the most complex conflict-sensitive operating environments for extractive industries anywhere in the world. The DRC holds some of the world's largest reserves of cobalt, coltan (columbite-tantalite), cassiterite, gold, copper, and diamonds, concentrated particularly in the eastern provinces of North Kivu, South Kivu, Maniema, and Tanganyika, and in the southern Copperbelt provinces of Haut-Katanga and Lualaba. These mineral resources have been both a cause and a funding source for armed conflict since the mid-1990s.

The relationship between minerals and conflict in eastern DRC is documented extensively in United Nations Group of Experts reports dating back to 2001. Armed groups including the FDLR, various CNDP successor organizations, the M23 movement, and numerous locally formed militia have derived revenue from taxing artisanal mining operations, controlling mineral trading routes, and extorting mining communities. The Kimberley Process Certification Scheme, established in 2003 to address conflict diamonds, was later extended in concept to colored gemstones and industrial minerals through OECD Due Diligence Guidance frameworks and initiatives like the ICGLR Regional Certification Mechanism.

For companies using the Xeltis Nova7 platform, understanding the specific conflict dynamics of the operational area is essential. The platform's intelligence layers include data on armed group activity patterns, historical incident reports, artisanal mining zone locations, and community vulnerability indices that are directly relevant to conflict sensitivity analysis. A satellite-detected geological prospect in North Kivu may show strong mineral indicators but sit within an area where artisanal miners have established community livelihood dependencies over decades — approaching that area without conflict sensitivity analysis risks displacement-driven conflict. The same prospect analyzed through the platform's governance layer may reveal that a provincial mining license exists in overlapping coordinates, creating a legal uncertainty that could become a flashpoint.

International Alert has worked in the DRC since 1997 and has developed specific tools for conflict analysis in the DRC mining sector, including the Security Risk Analysis Tool, guidance on FPIC processes adapted for DRC customary land tenure systems, and protocols for engaging with artisanal and small-scale miners (ASM) who are often the most conflict-vulnerable actors in the mining chain.""",
            },
            {
                "title":      "Key Standards and Frameworks",
                "duration":   "5 min",
                "sort_order": 4,
                "content": """International Alert's conflict sensitivity training is grounded in a set of internationally recognized standards and frameworks that provide both analytical tools and accountability mechanisms for responsible extractive operations. Understanding these standards is essential for any professional operating in or investing in the mining sector in fragile and conflict-affected states.

The OECD Due Diligence Guidance for Responsible Supply Chains of Minerals from Conflict-Affected and High-Risk Areas (the OECD Guidance) is the primary international standard for conflict-sensitive mineral supply chains. First published in 2011 and now in its third edition, the OECD Guidance establishes a five-step due diligence process: establish strong company management systems; identify and assess risks in the supply chain; design and implement a strategy to respond to identified risks; carry out independent third-party audit of supply chain due diligence; and report annually on supply chain due diligence. The guidance addresses three categories of minerals specifically linked to conflict financing in central and western Africa: tin, tantalum, tungsten, and gold.

The Voluntary Principles on Security and Human Rights (VPs), launched in 2000 by the governments of the United States and United Kingdom together with extractive industry companies and human rights NGOs, provide guidance for companies on maintaining the security of their operations while ensuring respect for human rights. The VPs address risk assessment, relations with public security forces, and relations with private security providers. For DRC operations in particular, the VPs are essential because the national armed forces have been documented committing human rights abuses, and many mining companies rely on FARDC deployments for site protection.

The EITI Standard (Extractive Industries Transparency Initiative), to which the DRC has been a member since 2007, requires companies to disclose payments made to governments and requires governments to disclose revenues received from extractive companies. EITI transparency is a conflict sensitivity tool because payment secrecy and revenue mismanagement are primary grievance sources for communities and civil society in resource-rich countries. The IFC Performance Standards, the UN Guiding Principles on Business and Human Rights (the Ruggie Framework), and the ISO 26000 Social Responsibility standard round out the key reference frameworks that International Alert uses in its training programs.""",
            },
        ],
    },
    {
        "title":       "Conflict Analysis in Mining Contexts",
        "description": "Master the analytical tools International Alert uses to identify, map, and understand conflict drivers, stakeholder dynamics, and context-specific risks in mineral extraction environments.",
        "level":       "Intermediate",
        "color":       "#8B5CF6",
        "icon":        "🔍",
        "sort_order":  2,
        "lessons": [
            {
                "title":      "Understanding Structural Conflict Drivers",
                "duration":   "6 min",
                "sort_order": 1,
                "content": """Structural conflict drivers are the deep, persistent conditions in a society that create the underlying conditions for violent conflict to emerge. Unlike immediate triggers — an election, a security incident, a price shock — structural drivers operate over years and decades, shaping the fault lines along which conflict eventually fractures. For the mining industry, understanding structural drivers is essential because large projects operate over timeframes of 10–30 years, during which those drivers will inevitably produce tensions that the company must navigate.

In mineral-rich regions of sub-Saharan Africa, the most common structural conflict drivers include: resource-dependent governance characterized by rent-seeking behavior and limited accountability; historical patterns of exclusion in which particular ethnic or regional groups have been systematically marginalized from economic and political participation; land tenure insecurity in which customary rights are not legally recognized and therefore cannot be defended through formal mechanisms; infrastructure deficits that concentrate economic benefits in urban centers while rural areas around mines receive few public services; and demographic pressures including high youth unemployment that make populations vulnerable to recruitment by armed groups or criminal networks.

For mining companies, the temptation is to treat structural drivers as background conditions that exist independently of business operations — the country is poor and badly governed, that is not our fault. International Alert's research shows that this approach is both analytically wrong and operationally dangerous. Mining projects do not simply enter a context; they transform it. A large mine in a region with weak governance creates new rents — in the form of employment, contracts, royalties, and infrastructure — that all existing political actors will compete to access. That competition can accelerate the very structural drivers the company considered to be pre-existing background conditions.

The practical implication for Xeltis Nova7 users is that before committing to a mineral prospect, the structural conflict drivers analysis should be an explicit part of the feasibility assessment. The platform's governance and community intelligence layers provide indicators relevant to this analysis: land tenure dispute density, historical conflict incidents, state service delivery gaps, and demographic stress indices. These should be read not as risks to be managed defensively but as contextual factors that will shape what kind of project is viable, what community engagement approach is required, and what level of local benefit-sharing investment is needed to maintain a social license to operate.""",
            },
            {
                "title":      "Stakeholder Mapping for Extractive Projects",
                "duration":   "6 min",
                "sort_order": 2,
                "content": """Stakeholder mapping is a core tool of conflict-sensitive practice. It identifies all actors who have an interest in, are affected by, or can influence a mining project — and then analyzes the relationships between those actors in terms of power, interests, and positions on the project. Done well, a stakeholder map reveals the conflict dynamics that the project will have to navigate and identifies entry points for constructive engagement.

International Alert's stakeholder mapping methodology for extractive contexts distinguishes four categories of stakeholders: primary stakeholders (those directly affected — communities adjacent to the mine site, artisanal miners operating in the concession area, landholders whose land will be affected); secondary stakeholders (those with an institutional interest — government ministries, environmental regulators, the army and police, NGOs, trading companies, investor communities); key influencers (those whose support or opposition can determine whether the project succeeds — traditional authorities, religious leaders, regional political figures, national media); and international stakeholders (bilateral donors, multilateral lenders, international CSOs, diasporic communities).

For each identified stakeholder, the mapping asks: What are their interests in relation to this project? What is their current position — supportive, neutral, or opposed? What is their power to advance or obstruct the project? Who are their allies and adversaries among other stakeholders? A key insight from International Alert's field work is that positions are not fixed — a community leader who is initially opposed to a project may become a constructive partner if their legitimate concerns about land compensation are addressed early. Conversely, a government official who appears supportive may be building a coalition to redirect project revenues once operations begin.

The Xeltis Nova7 platform supports stakeholder mapping by providing data on community composition, historical protest events, government concession license holders, artisanal mining zone boundaries, and NGO presence in the operating area. This data should be integrated with direct community engagement — desktop data provides the structure for mapping, but the actual interests and relationships of local stakeholders can only be captured through respectful dialogue. International Alert recommends a minimum of three cycles of stakeholder engagement before final mine development decisions are made: an initial listening exercise, a structured consultation on project design, and a co-design process for the community benefit framework.""",
            },
            {
                "title":      "Context Analysis — The DRC Mineral Sector",
                "duration":   "7 min",
                "sort_order": 3,
                "content": """Context analysis in the DRC mineral sector requires understanding the political economy of minerals at three levels simultaneously: national, provincial, and local. Each level has its own governance dynamics, actors, and conflict drivers, and they interact in ways that can either amplify or dampen local conflict risks. Missing any one level produces an incomplete picture that leaves critical risks unidentified.

At the national level, the DRC's mineral sector is governed by the Mining Code (Code Minier), which was revised in 2018 to increase the state's share of revenues from mining projects. The revised Code raised royalty rates, increased the state's mandatory equity stake in projects through the state mining company Gécamines, and introduced a provision for the renegotiation of existing mining contracts — provisions that created significant uncertainty in the investment environment. At the national level, the key conflict risk is the opacity of the licensing process and the tendency of senior political figures to extract rents by inserting themselves into licensing and contracting procedures.

At the provincial level, the decentralization process initiated by the 2006 DRC Constitution gave provinces 40 percent of mining royalties collected within their territory — in theory. In practice, the financial transfers between Kinshasa and the provinces have been irregular and contested, creating fiscal grievances that provincial governments sometimes mobilize into political opposition to central government mining policies. The provincial governments of Haut-Katanga, Lualaba, North Kivu, and South Kivu have each developed their own approaches to mining governance that sometimes diverge significantly from national frameworks.

At the local level, land rights are the primary conflict driver. The DRC's formal legal system does not recognize customary land ownership — the state owns all land, and rural communities hold use rights that are not legally protected against cancellation for a development project. This creates a structural vulnerability for communities and a structural conflict driver that all mining projects in the DRC must actively address. International Alert works with local communities to document customary rights, with legal advocates to strengthen their negotiating position, and with companies to develop fair compensation frameworks that go beyond minimum legal requirements. The Xeltis platform's land intelligence layer maps the overlap between formal concession boundaries and customary land use areas, providing a critical first indicator of potential land rights conflicts.""",
            },
            {
                "title":      "The International Alert CSAT Tool",
                "duration":   "5 min",
                "sort_order": 4,
                "content": """International Alert developed the Conflict Sensitivity Assessment Tool (CSAT) to provide a structured methodology for companies and organizations to systematically evaluate their conflict sensitivity across all phases of a project — from exploration and feasibility, through construction and operations, to closure and post-closure. The CSAT is designed to integrate with standard environmental and social impact assessment (ESIA) processes but adds an explicit conflict lens that conventional ESIAs often lack.

The CSAT is organized around five assessment domains. Governance and Political Economy evaluates the quality of governance in the operating context, including licensing transparency, revenue management, security sector oversight, and government accountability. Community Relations and Social Contract assesses the nature of the company's relationships with affected communities, including the legitimacy of consent processes, the equity of benefit-sharing, and the responsiveness of grievance mechanisms. Resource Competition and Land Rights examines whether the project creates or exacerbates competition over land, water, minerals, or other resources between different groups. Employment and Economic Impacts analyzes whether employment practices, local procurement, and economic multiplier effects reduce or increase inequality and social tension. Security and Human Rights reviews the security arrangements around the operation and their compliance with the Voluntary Principles and international human rights standards.

For each domain, the CSAT uses a scoring methodology that produces a Conflict Sensitivity Rating — from RED (high conflict risk, immediate action required) to AMBER (significant risks requiring active management) to GREEN (acceptable risk level with monitoring). The ratings are not static: they should be updated at each project milestone and whenever significant changes occur in the operating context.

Integrating the CSAT with the Xeltis Nova7 platform creates a powerful analytical system: the platform provides real-time data inputs — incident reports, land use changes, community vulnerability indices, governance indicators — that keep the CSAT analysis current, while the CSAT provides the conflict lens that contextualizes what the platform's data means for responsible operation.""",
            },
        ],
    },
    {
        "title":       "Natural Resource Governance",
        "description": "Examine the frameworks, standards, and legal structures that govern mineral wealth — from EITI transparency to DRC mining law — and understand how governance gaps drive conflict.",
        "level":       "Intermediate",
        "color":       "#10B981",
        "icon":        "⚖️",
        "sort_order":  3,
        "lessons": [
            {
                "title":      "The Resource Curse and How to Avoid It",
                "duration":   "5 min",
                "sort_order": 1,
                "content": """The resource curse — also known as the paradox of plenty — describes the counterintuitive phenomenon whereby countries with abundant natural resources, particularly oil, gas, and minerals, tend to have worse economic development outcomes, weaker governance, and higher rates of conflict than resource-poor countries. First systematically documented by Richard Auty in 1993 and subsequently analyzed by economists including Jeffrey Sachs, Andrew Warner, Paul Collier, and Anke Hoeffler, the resource curse has become one of the most discussed concepts in development economics and political science.

Three mechanisms explain the resource curse most convincingly. The first is the Dutch Disease effect: when a country's currency appreciates due to large resource export earnings, it becomes harder for other sectors — manufacturing, agriculture, tourism — to compete internationally, so the economy becomes dependent on a single extractive sector. The second mechanism is the rentier state dynamic: governments that derive revenues primarily from resource rents rather than from taxes on citizens face weaker accountability pressures — citizens who do not pay taxes feel less entitled to demand good governance. The third mechanism is the conflict resource dynamic: valuable, lootable resources attract armed actors who can fund their operations by taxing or seizing mineral wealth.

Avoiding the resource curse requires action at multiple levels, but companies operating in resource-rich environments can make a significant difference through deliberate choices about how they structure their relationships with governments and communities. International Alert identifies three priority interventions: payment transparency (publishing all payments made to governments, by jurisdiction, through EITI and voluntary disclosure mechanisms); local value addition (deliberately structuring procurement and employment to maximize local economic multipliers rather than importing labor and materials); and community benefit structures that create direct accountability between mining revenues and local public services, bypassing central government capture where possible.

The Xeltis platform supports all three through its governance intelligence layer, procurement tracking capabilities, and community benefit analysis tools. Users who systematically apply these tools and disclose their findings publicly are positioned to demonstrate that their operations are adding to, rather than subtracting from, the development prospects of their host communities — which is both the right thing to do and the most effective long-term strategy for maintaining a social license to operate.""",
            },
            {
                "title":      "EITI and Revenue Transparency",
                "duration":   "6 min",
                "sort_order": 2,
                "content": """The Extractive Industries Transparency Initiative (EITI) is the global standard for the transparent and accountable management of oil, gas, and mineral resources. Established in 2003 following a campaign by civil society groups and championed initially by then-UK Prime Minister Tony Blair at the World Summit on Sustainable Development, EITI has grown to encompass 55 implementing countries, covering more than half of global oil production and a significant share of global mining activity.

The EITI Standard requires member countries to disclose revenues paid by extractive companies and received by government, reconciled by an independent administrator. The Standard was substantially updated in 2016 and 2019 to extend its scope beyond payment-revenue reconciliation to include disclosure of beneficial ownership (who actually owns the companies receiving licenses), the terms of contracts between companies and governments, the management of state-owned enterprises in the sector, and the extent to which resource revenues translate into tangible improvements in public services. This broader scope transforms EITI from a narrow accounting exercise into a tool for comprehensive governance transparency.

For the DRC, EITI membership since 2007 has produced a substantial body of publicly available data on mining revenue flows, though the quality and timeliness of the data has been inconsistent. The EITI DRC reports reveal patterns of interest to conflict-sensitive analysts: they document the gap between reported revenues and actual budget allocations to mining regions, identify companies operating under opaque license structures, and show the extent to which artisanal mining revenues are captured by formal or informal taxation systems.

When analyzed alongside the Nova7 platform's data layers, EITI disclosures can help users identify mining concessions where revenue opacity creates conflict risk — areas where local communities are aware that large mineral wealth is being extracted but see little evidence of the revenues reaching local public services. This awareness-without-benefit dynamic is one of the most reliable predictors of community resistance and conflict escalation that International Alert has identified in its field research across the DRC, Sierra Leone, Guinea, and Liberia.""",
            },
            {
                "title":      "DRC Mining Law and the Regulatory Framework",
                "duration":   "6 min",
                "sort_order": 3,
                "content": """The DRC's mining regulatory framework is governed by the Mining Code (Loi n°007/2002 du 11 juillet 2002 portant Code Minier, as amended by Law n°18/001 of March 2018) and the Mining Regulations (Règlement Minier) of 2003. This framework establishes the types of mining rights, the processes for obtaining and maintaining them, the environmental and social obligations of licensees, and the fiscal regime governing royalties, taxes, and equity participation. For anyone operating in or investing in the DRC mineral sector, a working understanding of this framework is essential to both legal compliance and conflict risk management.

The 2018 revision of the Mining Code introduced significant changes from an investor perspective: it raised royalty rates from 2% to 3.5% for most minerals and to 10% for strategic minerals (a category the government applied to cobalt), increased the mandatory state equity participation from 5% to 10% free carry, strengthened the ability of the government to renegotiate contracts it deems contrary to national interests, and extended the list of products that can be classified as strategic at the government's discretion. These provisions introduced significant legal uncertainty into the investment environment.

For conflict sensitivity purposes, the most important provisions of the DRC Mining Code relate to community development. The Code requires mining companies to establish a Community Development Plan as part of their Environmental and Social Impact Assessment, and to contribute 0.3% of annual turnover to a community development fund. It also requires companies to hire a minimum percentage of local employees, though enforcement varies significantly by province. Where these requirements are enforced, they provide a legal foundation for community benefit-sharing that reduces conflict risk.

Where legal requirements are ignored or circumvented — which remains common in the DRC's governance environment — the absence of promised community benefits becomes a source of grievance that frequently escalates into project disruption or violence. International Alert advocates for companies to exceed minimum legal requirements, treating community investment not as a compliance obligation but as a core component of their conflict prevention strategy. The Xeltis platform's compliance layer allows users to track their obligations under both national mining law and international standards simultaneously, flagging gaps before they become grievances.""",
            },
            {
                "title":      "Community Benefit Sharing and Social License",
                "duration":   "5 min",
                "sort_order": 4,
                "content": """The concept of social license to operate (SLO) — the ongoing acceptance or approval of a company's operations by its local community and other stakeholders — has become central to mining industry practice over the past two decades. Unlike a legal mining license, which is granted once and maintained through regulatory compliance, a social license is dynamic: it must be continuously earned through consistent, respectful, and mutually beneficial relationships between the company and the communities in which it operates.

International Alert's research on social license dynamics in African mining contexts identifies five factors as most predictive of whether companies maintain or lose their social license: equity of employment and procurement (are local communities benefiting economically, or are most jobs and contracts going to outsiders?); quality of consultation (do communities feel genuinely heard in project decision-making, or are consultations treated as procedural box-ticking?); reliability of commitments (does the company deliver on its community investment promises, or do commitments made during license application disappear once construction begins?); responsiveness of grievance mechanisms (can community members raise complaints and receive timely, fair responses, or are grievances ignored until they escalate?); and respect for authority structures (does the company engage with the legitimate community leaders and customary institutions, or does it undermine these structures?).

For Xeltis Nova7 users, the community intelligence layer provides indicators relevant to social license monitoring: frequency of community protests and blockades in the operating area, land rights dispute records, previous company-community agreement compliance records, and media coverage of project-related tensions. The platform also provides access to International Alert's Community Benefit Sharing Framework templates, adapted for DRC legal and customary contexts, which provide a structured approach for designing and implementing benefit-sharing arrangements that build rather than undermine social license.

Users who implement these frameworks as part of their project design — not as an afterthought once construction has begun — are significantly less likely to face the social license failures that derail projects and generate conflict. The economic case is compelling: projects with strong social licenses complete construction on schedule at a rate approximately 60% higher than those facing community opposition, based on International Alert's analysis of 47 extractive projects across sub-Saharan Africa.""",
            },
        ],
    },
    {
        "title":       "Community Engagement and FPIC",
        "description": "Learn how to design and implement genuine Free, Prior and Informed Consent processes, multi-stakeholder dialogue, effective grievance mechanisms, and gender-sensitive engagement for mining communities.",
        "level":       "Intermediate",
        "color":       "#F59E0B",
        "icon":        "🤝",
        "sort_order":  4,
        "lessons": [
            {
                "title":      "Free, Prior and Informed Consent Explained",
                "duration":   "5 min",
                "sort_order": 1,
                "content": """Free, Prior and Informed Consent (FPIC) is the principle that indigenous and local communities have the right to give or withhold their consent to projects that affect their lands, territories, and resources, and that this consent must be obtained freely (without coercion or manipulation), prior to any project commencement, and based on full information about the project and its likely impacts. FPIC is enshrined in the United Nations Declaration on the Rights of Indigenous Peoples (UNDRIP, 2007), the ILO Convention 169 on Indigenous and Tribal Peoples (1989), and the International Finance Corporation's Performance Standard 7 on Indigenous Peoples.

The legal status of FPIC in the DRC is complex. The DRC has not ratified ILO 169, and the country's legal system does not formally recognize indigenous peoples as a legal category with specific rights, though Batwa/Bambuti forest-dwelling communities are increasingly recognized as a distinct group requiring specific protections under international standards. However, the broader principle of community consent is effectively operationalized through the DRC Mining Code's ESIA requirements and Community Development Plan obligations. For companies seeking financing from multilateral development banks or export credit agencies, IFC Performance Standards on FPIC apply regardless of whether the host country has formally adopted UNDRIP.

International Alert's work on FPIC in DRC mining contexts has identified several common failure modes. The most common is treating FPIC as a one-time event — holding a single community meeting at the exploration stage, documenting attendance, and declaring consent obtained. Genuine FPIC is an ongoing process: it requires separate processes with different community segments (men and women separately, youth separately, different clans or lineages separately), it requires that project information be available in local languages and in formats accessible to non-literate community members, it must allow adequate time for community deliberation using customary decision-making processes, and it must be revisited at every major project decision point.

FPIC processes that are rushed, incomplete, or non-inclusive are not only ethically inadequate — they are practically counterproductive, since communities that discover later that they were not genuinely consulted typically withdraw consent, often escalating to conflict. International Alert's research on 23 FPIC processes in DRC mining contexts found that projects investing more than 90 days in genuine pre-consent engagement faced 78% fewer community-initiated project delays than those conducting pro-forma consultations over less than two weeks.""",
            },
            {
                "title":      "Multi-Stakeholder Dialogue Processes",
                "duration":   "6 min",
                "sort_order": 2,
                "content": """Multi-stakeholder dialogue (MSD) is a structured approach to bringing together different actors — companies, government bodies, civil society, and community representatives — in a facilitated process to jointly analyze problems and develop shared solutions. MSD is a primary tool in International Alert's conflict prevention methodology because it addresses one of the root causes of project-related conflict: the absence of legitimate forums where grievances can be expressed, interests can be negotiated, and decisions can be made in ways that all parties accept as fair.

Effective multi-stakeholder dialogue for extractive projects requires careful design across several dimensions. Inclusivity matters enormously: MSD processes that include only the most articulate, most formally educated, or most politically connected community members risk creating an elite capture problem in which agreements made in the dialogue do not reflect the interests of the most affected and most vulnerable community members. International Alert works with partners to design selection processes for community representatives that reflect the actual diversity of the community — including customary authorities, women's groups, youth organizations, artisanal miners, farmers, and displaced community members.

Independence of facilitation is essential. Companies facilitating their own consultations face an inherent credibility problem. When all parties know that the process is controlled by the entity with the most to gain from a particular outcome, the trust required for genuine dialogue cannot develop. International Alert and its local partner organizations in the DRC provide independent facilitation services for mining project dialogue processes that have established track records of impartiality.

Transparency of process is equally critical. All stakeholders must understand what decisions are being made in the dialogue, which decisions are genuinely open to influence, and which are fixed constraints. Nothing destroys dialogue trust faster than participants discovering that the company had already made a decision that the dialogue was supposedly deliberating. When certain parameters of a project are fixed — the technology choice, the environmental permit conditions, the safety requirements — these should be disclosed upfront so that the dialogue focuses on the genuine decision spaces: employment and procurement preferences, community benefit allocation, land compensation arrangements, and monitoring and grievance processes.""",
            },
            {
                "title":      "Grievance Mechanisms in Mining Operations",
                "duration":   "5 min",
                "sort_order": 3,
                "content": """Operational grievance mechanisms are formal systems that allow community members, workers, and other affected stakeholders to register complaints about a company's activities and to receive a timely, fair, and transparent response. Under Principle 29 of the United Nations Guiding Principles on Business and Human Rights (the Ruggie Principles), companies have a responsibility to establish or participate in operational-level grievance mechanisms that meet eight effectiveness criteria: legitimacy, accessibility, predictability, equitability, transparency, rights-compatibility, a source of continuous learning, and engagement with stakeholders in design and performance.

In mining contexts in the DRC, effective grievance mechanisms are particularly critical because the asymmetry of power between a large multinational company and a rural community is extreme. Without a formal mechanism for raising concerns, communities resort to informal channels — approaching company employees directly, enlisting NGO advocates, organizing protests, or in the worst cases, taking physical action against company infrastructure. Each of these informal channels carries escalation risk. A formal, responsive grievance mechanism reduces escalation by providing an accessible, predictable, and fair alternative.

International Alert's design guidelines for mining grievance mechanisms in DRC contexts emphasize four non-negotiable features: local language accessibility (all grievance intake must be possible in Swahili, Lingala, or other local languages, not only in French); multiple access channels (written forms at community liaison offices, verbal registration through community liaison officers, and anonymous hotlines); gender-separate intake processes (women in many DRC communities will not come forward with grievances in mixed-gender settings, particularly for issues related to sexual harassment or domestic-economic impacts); and clear timelines with accountability (every registered grievance receives an acknowledgement within 48 hours, an initial response within 10 working days, and a final resolution notification within 30 working days).

Companies that implement these features and demonstrate through their actual response record that the mechanism works fairly and promptly see significant reductions in both the frequency of community incidents and the costs associated with managing those incidents. International Alert's monitoring data from four DRC mining operations shows an average reduction of 64% in community-initiated security incidents in the 24 months following implementation of compliant grievance mechanisms.""",
            },
            {
                "title":      "Gender and Social Inclusion in Mining Communities",
                "duration":   "5 min",
                "sort_order": 4,
                "content": """Gender dimensions of mining are frequently overlooked in project planning and community engagement — an oversight that both represents a human rights failure and creates significant operational risks. The extractive sector's global workforce is overwhelmingly male, its economic benefits tend to flow primarily to men, its negative social impacts fall disproportionately on women, and its standard community consultation processes typically exclude women's voices. Addressing these gender imbalances is not only ethically required; it is operationally essential for projects operating in accordance with conflict-sensitive principles.

International Alert's gender research in DRC mining communities documents consistent patterns: when large mines arrive in a community, male labor migration increases, disrupting family structures and community social bonds; cash economies replace subsistence economies faster for men than for women, creating new economic inequalities; alcohol and entertainment establishments cluster around mine sites, increasing risks of gender-based violence; customary land rights, which in many DRC communities are held by men, are more readily negotiated away without women's consent in compensation processes. At the same time, women in mining communities have often developed significant adaptive capacities — informal trade networks, savings groups, cooperative farming arrangements — that constitute local capacities for peace that conflict-sensitive project design should explicitly support.

Practical gender-sensitive project design for DRC mining contexts requires several specific measures. Community engagement processes must include gender-disaggregated consultations — separate sessions for women that allow them to identify impacts and priorities that they would not raise in mixed-gender settings. Employment outreach must actively recruit women for roles beyond traditional categories, to include technical and supervisory positions, with training programs for women who lack formal qualifications but demonstrate capability. Procurement processes should include preference criteria for women-owned businesses in community-level contracts.

Community benefit investments should be directed in part toward women's priorities as identified in gender-disaggregated consultations — which are frequently different from men's priorities and often include health services, school facilities, and water access. Social inclusion analysis must also address other marginalized groups including youth without formal education, ethnic minorities, persons with disabilities, and artisanal miners at risk of displacement. International Alert's Gender in Extractives toolkit, adapted specifically for DRC contexts, provides facilitation guides, survey instruments, and analysis frameworks that mining companies can use to integrate gender and social inclusion systematically into their project design.""",
            },
        ],
    },
    {
        "title":       "Conflict-Sensitive Operations",
        "description": "Apply conflict sensitivity principles to day-to-day mining operations — from site-level risk assessment and security management to responsible mineral sourcing and conflict-sensitive M&E.",
        "level":       "Advanced",
        "color":       "#EF4444",
        "icon":        "🏗️",
        "sort_order":  5,
        "lessons": [
            {
                "title":      "Site-Level Conflict Risk Assessment",
                "duration":   "6 min",
                "sort_order": 1,
                "content": """A site-level conflict risk assessment (CRA) is a systematic analysis of the specific conflict risks facing a proposed or operating mining project, conducted at the level of the mine site and its immediate community and regional environment. It differs from a national or regional conflict analysis in its granularity: rather than analyzing the broad political economy of a country or province, the CRA focuses on the specific actors, resources, relationships, and dynamics that the project will directly interact with. International Alert's CRA methodology has been applied in over 40 extractive sector contexts across Africa, Asia, and Latin America.

The CRA methodology proceeds in five phases. Phase 1 — Context Mapping — establishes the parameters of the analysis: the project site boundary, the zone of influence (typically a 50km radius for a medium-to-large mine), the key community groups within that zone, the relevant government authorities, the security actors, the civil society organizations, and the existing economic activities that will be affected by the project. Phase 2 — Conflict Driver Identification — systematically identifies and characterizes the main structural and trigger conflict drivers operating in the project area. Phase 3 — Impact-Conflict Interaction Analysis — traces the specific pathways through which the project's operational activities will interact with identified conflict drivers, asking for each major project activity how it touches the conflict drivers identified. Phase 4 — Risk Rating and Prioritization — produces a risk matrix that rates each identified risk by likelihood and severity. Phase 5 — Mitigation Strategy Development — designs specific operational adjustments, community engagement measures, and monitoring protocols to address each high-priority risk.

The Xeltis Nova7 platform supports site-level CRA through several of its intelligence layers. The community intelligence layer provides historical protest event data, community composition information, and livelihood vulnerability indices. The governance layer provides license dispute data, state actor presence information, and revenue flow transparency indicators. The security layer provides historical armed group incident data and security force deployment records.

Used together and analyzed through International Alert's CRA methodology, these layers provide the data foundation for a rigorous site-level conflict risk assessment — a process that has traditionally required weeks of field research and expert consultation but can now be substantially accelerated using platform intelligence. This integration of field methodology with real-time satellite and governance data is one of the most significant operational advances International Alert has identified in conflict-sensitive practice over the past decade.""",
            },
            {
                "title":      "Security and Human Rights — The Voluntary Principles",
                "duration":   "5 min",
                "sort_order": 2,
                "content": """The Voluntary Principles on Security and Human Rights (VPs) provide the primary international framework for managing the tension between operational security needs and human rights obligations in extractive industry contexts. Established in 2000 through a multi-stakeholder process convened by the US State Department and UK Foreign Office, the VPs were initially developed in response to documented cases of human rights abuses committed by or in association with security forces protecting oil and mining operations in countries including Nigeria, Colombia, and Indonesia. The VP initiative currently includes governments, extractive companies, and NGOs as full participants.

The VPs address three distinct security actor categories. For public security forces (national armies and police), the VPs establish guidance on risk assessment (before engaging public security forces, companies should assess their human rights record and operational capacity), formal agreements (security agreements should include explicit human rights obligations and monitoring mechanisms), incident reporting (companies should promptly report and follow up on any human rights incidents involving public security forces deployed at or around their operations), and benefits and payments (companies should not make unofficial payments to security commanders and should ensure that all support to public security forces is transparent and proportionate).

In the DRC context, this guidance is particularly challenging because the national armed forces (FARDC) have documented histories of serious human rights violations, yet many mines in eastern DRC cannot function without some form of FARDC presence given the security environment. International Alert works with mining companies to navigate this tension through a structured process: conducting human rights due diligence on specific FARDC units before accepting their deployment, establishing written protocols that explicitly prohibit abusive conduct, training FARDC personnel in human rights and use-of-force standards, and implementing an independent monitoring system that documents any incidents and ensures accountability.

For private security providers, the VPs establish standards for selection and vetting (security providers should be screened for human rights compliance and training standards), contractual requirements (contracts should explicitly prohibit excessive use of force, torture, and other human rights violations), training requirements (security personnel should receive training in human rights, use-of-force principles, and site-specific community relations protocols), and monitoring and accountability. International Alert works with mining companies in the DRC to develop VP implementation plans that are specific to their operating contexts, including customized human rights training for security personnel and incident reporting systems that create accountability without compromising operational security.""",
            },
            {
                "title":      "Responsible Mineral Sourcing",
                "duration":   "5 min",
                "sort_order": 3,
                "content": """Responsible mineral sourcing — ensuring that the minerals a company buys, processes, or uses in its products do not originate from conflict-affected areas in ways that contribute to financing armed conflict or human rights abuses — is both an ethical obligation and an increasingly mandatory legal requirement for companies operating in and trading minerals from conflict-affected regions. The legal landscape has evolved rapidly: the Dodd-Frank Act Section 1502 (United States, 2010) required publicly listed US companies to disclose whether their products contain conflict minerals from the DRC or neighboring countries; the EU Conflict Minerals Regulation (effective from January 2021) established mandatory due diligence requirements for EU companies importing tin, tantalum, tungsten, and gold from conflict-affected and high-risk areas.

International Alert's approach to responsible sourcing in the DRC context is informed by its direct experience with the interaction between artisanal mining and armed conflict. The organization distinguishes between three categories of ASM-produced minerals from the DRC: those from areas with effective government control, functioning mining cooperatives, and no documented armed group presence (relatively low conflict risk); those from areas with documented conflict risk indicators but active remediation programs through initiatives like ITSCI (the ITRI Tin Supply Chain Initiative) or the RMAP (Responsible Minerals Assurance Process) (medium risk requiring active management); and those from areas with active armed group presence, documented mineral taxation or seizure, or other confirmed conflict financing (high risk, requiring supply chain suspension pending resolution).

For companies using Xeltis Nova7, the platform's security and governance intelligence layers provide real-time indicators relevant to responsible sourcing decisions. Historical armed group incident data, FARDC presence maps, documented mineral trading route security conditions, and OECD Guidance compliance records for active mining cooperatives in a given area can all be accessed through the platform. This intelligence, combined with International Alert's responsible sourcing guidance protocols, enables companies to make informed, defensible sourcing decisions — moving away from blanket bans on DRC minerals (which harm legitimate artisanal miners) toward risk-proportionate sourcing strategies that support responsible supply chains while excluding conflict-linked sources.

The business case for responsible sourcing extends beyond compliance: downstream buyers, particularly battery manufacturers and electronics companies, increasingly require supplier-level due diligence documentation as a condition of purchase. Companies that build robust responsible sourcing systems now are positioning themselves for preferential access to buyers who will accept nothing less.""",
            },
            {
                "title":      "Conflict-Sensitive Monitoring and Evaluation",
                "duration":   "5 min",
                "sort_order": 4,
                "content": """Conflict-sensitive monitoring and evaluation (M&E) is the ongoing process of tracking whether a company's operations are having the intended effect on its conflict risk profile — and adjusting operational practices in response to what the monitoring reveals. It closes the loop between conflict risk assessment (which identifies risks at a point in time) and operational practice (which needs to adapt as the context evolves). Without robust M&E, even the best-designed conflict sensitivity frameworks can drift into irrelevance as the operating environment changes.

International Alert's conflict-sensitive M&E framework for extractive operations is built around four categories of indicators. Context indicators track changes in the external conflict environment that may affect project risk — these include armed group activity reports, election-related tensions, commodity price shocks, government policy changes, and regional conflict dynamics. Operational indicators track the company's own practices against conflict-sensitive standards — employment localization rates, procurement localization rates, grievance mechanism response times, security incident rates, human rights training completion rates, and community engagement activity logs. Impact indicators attempt to measure whether the company's presence and activities are having the intended positive effects on conflict dynamics — community perception surveys, social cohesion indices, economic empowerment measures for women and youth, and monitoring of resource competition dynamics. Learning indicators track whether the organization is effectively using M&E findings to improve practice — documentation of practice changes in response to monitoring results, incident reviews and their outcomes, and adaptation of community engagement strategies.

The practical challenge of conflict-sensitive M&E in operating contexts like the DRC is data quality and collection logistics. Standard proxy indicators for conflict risk — number of incidents, media mentions, NGO reports — are systematically incomplete because many incidents go unreported and media coverage of remote mining areas is sparse. International Alert addresses this by training community monitors who can track local conflict dynamics and community perceptions through regular, structured conversations with community members.

Integrating community monitor reports with the Xeltis Nova7 platform's satellite and governance data layers produces a richer, more accurate conflict risk picture than either source could provide alone. This integrated approach to conflict-sensitive M&E — combining field-level community intelligence with real-time satellite monitoring of land use changes, security incidents, and governance indicators — is what International Alert's training programme equips mining professionals to design and implement. It represents the operational frontier of responsible mining practice in conflict-affected environments.""",
            },
        ],
    },
]

QUIZ_QUESTIONS = [
    {
        "question":    "What are the three components of International Alert's definition of conflict sensitivity?",
        "options":     ["Understand context, understand interactions, act on that understanding", "Avoid harm, seek peace, and build local capacity", "Assess risk, manage risk, and monitor risk outcomes", "Engage communities, support government, and protect environment"],
        "answer":      0,
        "sort_order":  1,
    },
    {
        "question":    "The Do No Harm framework was developed by which organization?",
        "options":     ["International Alert", "Collaborative for Development Action / Mary B. Anderson", "The World Bank Group", "United Nations Development Programme"],
        "answer":      1,
        "sort_order":  2,
    },
    {
        "question":    "What does FPIC stand for in the context of community engagement?",
        "options":     ["Free Public Investment Certificate", "Free, Prior and Informed Consent", "Fair Project Impact Consultation", "Formal Partnership and Integration Clause"],
        "answer":      1,
        "sort_order":  3,
    },
    {
        "question":    "The OECD Due Diligence Guidance for responsible mineral supply chains focuses primarily on which minerals?",
        "options":     ["Gold, copper, cobalt, and lithium", "Tin, tantalum, tungsten, and gold (3T + gold)", "Diamonds, emeralds, and rubies", "Iron ore, bauxite, and manganese"],
        "answer":      1,
        "sort_order":  4,
    },
    {
        "question":    "In what year were the Voluntary Principles on Security and Human Rights established?",
        "options":     ["1993", "1999", "2000", "2003"],
        "answer":      2,
        "sort_order":  5,
    },
    {
        "question":    "Under the 2006 DRC Constitution, what percentage of mining royalties are provinces entitled to receive?",
        "options":     ["10%", "20%", "40%", "60%"],
        "answer":      2,
        "sort_order":  6,
    },
    {
        "question":    "Which of the following best describes the 'resource curse' paradox?",
        "options":     ["Mining companies inevitably become unprofitable over time", "Resource-rich countries tend to have worse development outcomes than resource-poor ones", "Natural resources are always exhausted faster than expected", "Mining regions experience more seismic activity than non-mining regions"],
        "answer":      1,
        "sort_order":  7,
    },
    {
        "question":    "Under the UN Guiding Principles on Business and Human Rights, operational grievance mechanisms must meet how many effectiveness criteria?",
        "options":     ["4 criteria", "6 criteria", "8 criteria", "10 criteria"],
        "answer":      2,
        "sort_order":  8,
    },
    {
        "question":    "What does EITI stand for?",
        "options":     ["Environmental and Investment Transparency Initiative", "Extractive Industries Transparency Initiative", "European Infrastructure and Trade Institution", "Exploration and Intelligence Tracking Index"],
        "answer":      1,
        "sort_order":  9,
    },
    {
        "question":    "In International Alert's CSAT, what does a RED conflict sensitivity rating indicate?",
        "options":     ["The project is located in a high-income country", "Environmental compliance standards are being met", "High conflict risk requiring immediate operational action", "Community relations are assessed as strong and stable"],
        "answer":      2,
        "sort_order":  10,
    },
]

# ── Main ──────────────────────────────────────────────────────────────────────

def run():
    if not SERVICE_KEY:
        log.error("SUPABASE_SERVICE_ROLE_KEY not set in .env — aborting.")
        return

    log.info(f"Connecting to Supabase: {SUPABASE_URL}")
    sb = get_client()

    # ── Learning path ──────────────────────────────────────────────────────
    existing = sb.table('learning_paths').select('id').eq('provider', PATH['provider']).eq('title', PATH['title']).execute()
    if existing.data:
        path_id = existing.data[0]['id']
        log.info(f"Path already exists — id={path_id}")
    else:
        res = sb.table('learning_paths').insert({
            'title':       PATH['title'],
            'description': PATH['description'],
            'provider':    PATH['provider'],
            'level':       PATH['level'],
            'color':       PATH['color'],
            'icon':        PATH['icon'],
            'published':   True,
        }).execute()
        path_id = res.data[0]['id']
        log.info(f"Created learning path — id={path_id}")

    # ── Courses + lessons ──────────────────────────────────────────────────
    for c_data in COURSES:
        lessons_data = c_data.pop('lessons')

        existing_c = sb.table('learning_courses').select('id').eq('path_id', path_id).eq('title', c_data['title']).execute()
        if existing_c.data:
            course_id = existing_c.data[0]['id']
            log.info(f"  Course exists — {c_data['title']}")
        else:
            res = sb.table('learning_courses').insert({
                'path_id':    path_id,
                'title':      c_data['title'],
                'description':c_data['description'],
                'level':      c_data['level'],
                'color':      c_data['color'],
                'icon':       c_data['icon'],
                'sort_order': c_data['sort_order'],
                'published':  True,
            }).execute()
            course_id = res.data[0]['id']
            log.info(f"  Created course — {c_data['title']}")

        for l_data in lessons_data:
            existing_l = sb.table('learning_lessons').select('id').eq('course_id', course_id).eq('title', l_data['title']).execute()
            if existing_l.data:
                log.info(f"    Lesson exists — {l_data['title']}")
            else:
                sb.table('learning_lessons').insert({
                    'course_id':  course_id,
                    'title':      l_data['title'],
                    'content':    l_data['content'],
                    'duration':   l_data['duration'],
                    'sort_order': l_data['sort_order'],
                    'published':  True,
                }).execute()
                log.info(f"    Created lesson — {l_data['title']}")

    # ── Quiz questions ─────────────────────────────────────────────────────
    log.info("Seeding quiz questions …")
    for q in QUIZ_QUESTIONS:
        existing_q = sb.table('learning_quiz_questions').select('id').eq('path_id', path_id).eq('question', q['question']).execute()
        if existing_q.data:
            continue
        sb.table('learning_quiz_questions').insert({
            'path_id':    path_id,
            'question':   q['question'],
            'options':    q['options'],
            'answer':     q['answer'],
            'sort_order': q['sort_order'],
        }).execute()
    log.info("Quiz questions done.")
    log.info("✅  Seed complete.")

if __name__ == "__main__":
    run()

rule SouthUdan_Callout {
    meta:
        author = "Hussain"
        description = "Detects the domain embedded in SSH-One"
        source = "Udacity lab - static file analysis"
    strings:
        $domain = "darkl0rd.com" ascii nocase
    condition:
        $domain
}
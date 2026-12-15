<form $FormAttributes>
    <% if $Message %><div id="{$FormName}_error" class="alert alert-$MessageType mb-4"><span>$Message</span></div><% end_if %>
    <% loop $Fields %>$FieldHolder<% end_loop %>
    <% loop $Actions %>$Field<% end_loop %>
</form>

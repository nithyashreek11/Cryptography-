// ===========================
// static/script.js
// ===========================

function runHash(){

fetch('/hash',{
method:'POST',
headers:{
'Content-Type':'application/json'
},
body:JSON.stringify({
message:document.getElementById("msg").value
})
})
.then(res=>res.json())
.then(data=>{

document.getElementById("output").textContent = data.join("\n");

});

}